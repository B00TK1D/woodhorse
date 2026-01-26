#include <elf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static uint64_t u64_max(uint64_t a, uint64_t b) { return a > b ? a : b; }
static uint64_t u64_align_up(uint64_t x, uint64_t a) { return a ? ((x + a - 1) & ~(a - 1)) : x; }

int main(int argc, char *argv[]) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <input> <output>\n", argv[0]);
        return 1;
    }

    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("fopen"); return 1; }

    fseek(f, 0, SEEK_END);
    size_t file_size = ftell(f);
    fseek(f, 0, SEEK_SET);

    uint8_t *data = (uint8_t *)malloc(file_size);
    if (!data) { perror("malloc"); fclose(f); return 1; }
    if (fread(data, 1, file_size, f) != file_size) { perror("fread"); fclose(f); free(data); return 1; }
    fclose(f);

    if (file_size < sizeof(Elf64_Ehdr)) { fprintf(stderr, "Error: file too small\n"); free(data); return 1; }
    Elf64_Ehdr *ehdr = (Elf64_Ehdr *)data;
    if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 || ehdr->e_ident[EI_CLASS] != ELFCLASS64) {
        fprintf(stderr, "Error: not an ELF64 file\n");
        free(data);
        return 1;
    }
    if (ehdr->e_phentsize != sizeof(Elf64_Phdr)) {
        fprintf(stderr, "Error: unexpected phentsize\n");
        free(data);
        return 1;
    }

    uint64_t phoff = ehdr->e_phoff;
    uint16_t phnum = ehdr->e_phnum;
    size_t phdr_size = (size_t)phnum * sizeof(Elf64_Phdr);
    if (phoff + phdr_size > file_size) { fprintf(stderr, "Error: bad phoff\n"); free(data); return 1; }

    Elf64_Phdr *orig = (Elf64_Phdr *)(data + phoff);

    // --- pre-strip: remove section headers & trailing non-runtime data ---
    // Section headers are not required for execution. Clearing them removes .symtab/.strtab visibility.
    ehdr->e_shoff = 0;
    ehdr->e_shnum = 0;
    ehdr->e_shentsize = 0;
    ehdr->e_shstrndx = SHN_UNDEF;

    // Truncate the input image to the last byte referenced by any program header with file data.
    // This drops trailing section tables, debug info, .symtab/.strtab, etc (when not PT_LOAD-backed).
    uint64_t max_needed = 0;
    for (int i = 0; i < phnum; i++) {
        if (orig[i].p_type == PT_NULL) continue;
        if (orig[i].p_filesz == 0) continue;
        uint64_t end = orig[i].p_offset + orig[i].p_filesz;
        if (end > max_needed) max_needed = end;
    }
    if (max_needed == 0 || max_needed > file_size) {
        // If headers are weird, fall back to full file.
        max_needed = file_size;
    }
    file_size = (size_t)max_needed;

    // Count original PT_LOAD
    int orig_load = 0;
    for (int i = 0; i < phnum; i++) if (orig[i].p_type == PT_LOAD) orig_load++;

    const uint64_t PAGE = 0x1000;
    const int LOAD_LIMIT = 63;
    const int RESERVED_LOAD_FOR_PHDRS = 1;
    const int SPLIT_LOAD_LIMIT = LOAD_LIMIT - RESERVED_LOAD_FOR_PHDRS;

    // Worst-case: extra split LOAD headers, plus 1 PT_LOAD to map phdrs
    int max_extra = (orig_load < SPLIT_LOAD_LIMIT) ? (SPLIT_LOAD_LIMIT - orig_load) : 0;
    uint16_t new_phnum = (uint16_t)(phnum + max_extra + 1); // +1 for phdr_load

    size_t new_phoff = u64_align_up(file_size, 8);
    size_t out_size = new_phoff + (size_t)new_phnum * sizeof(Elf64_Phdr);

    uint8_t *out = (uint8_t *)malloc(out_size);
    if (!out) { perror("malloc out"); free(data); return 1; }
    memcpy(out, data, file_size);
    if (new_phoff > file_size) memset(out + file_size, 0, new_phoff - file_size);

    Elf64_Phdr *dst = (Elf64_Phdr *)(out + new_phoff);
    memcpy(dst, orig, phdr_size);

    int cur_phnum = phnum;
    int cur_load = orig_load;

    // Split only executable PT_LOADs, but stop once total PT_LOAD would exceed the limit.
    for (int i = 0; i < phnum && cur_load < SPLIT_LOAD_LIMIT; i++) {
        if (dst[i].p_type != PT_LOAD) continue;
        if ((dst[i].p_flags & PF_X) == 0) continue;

        uint64_t filesz = dst[i].p_filesz;
        uint64_t memsz = dst[i].p_memsz;
        uint64_t maxsz = u64_max(filesz, memsz);
        if (maxsz <= PAGE) continue;
        if (dst[i].p_align == 0) dst[i].p_align = PAGE;

        // We'll split only the file-backed portion (typical for PF_X).
        // First chunk stays in-place.
        uint64_t base_off = dst[i].p_offset;
        uint64_t base_va = dst[i].p_vaddr;

        uint64_t remaining_filesz = filesz;
        uint64_t remaining_memsz = memsz;

        uint64_t first_filesz = (remaining_filesz > PAGE) ? PAGE : remaining_filesz;
        uint64_t first_memsz = (remaining_memsz > PAGE) ? PAGE : remaining_memsz;
        dst[i].p_filesz = first_filesz;
        dst[i].p_memsz = first_memsz;

        uint64_t off = base_off + first_filesz;
        uint64_t va = base_va + first_memsz;
        remaining_filesz -= first_filesz;
        remaining_memsz -= first_memsz;

        // Add new chunks while we have remaining and load-limit headroom.
        while (remaining_filesz > 0 && cur_load < SPLIT_LOAD_LIMIT && cur_phnum < new_phnum) {
            // If adding another chunk would exceed LOAD_LIMIT, stop splitting and fold remainder into this last chunk.
            uint64_t chunk_filesz = (remaining_filesz > PAGE) ? PAGE : remaining_filesz;
            uint64_t chunk_memsz = (remaining_memsz > PAGE) ? PAGE : remaining_memsz;

            // If this is the last allowed split PT_LOAD, take everything remaining (may exceed PAGE).
            if (cur_load + 1 == SPLIT_LOAD_LIMIT) {
                chunk_filesz = remaining_filesz;
                chunk_memsz = remaining_memsz;
            }

            dst[cur_phnum] = dst[i];
            dst[cur_phnum].p_offset = off;
            dst[cur_phnum].p_vaddr = va;
            dst[cur_phnum].p_paddr = va;
            dst[cur_phnum].p_filesz = chunk_filesz;
            dst[cur_phnum].p_memsz = chunk_memsz;

            cur_phnum++;
            cur_load++;

            off += chunk_filesz;
            va += chunk_memsz;
            remaining_filesz -= chunk_filesz;
            remaining_memsz -= chunk_memsz;

            if (cur_load >= SPLIT_LOAD_LIMIT) break;
            if (chunk_filesz != PAGE) break; // we folded remainder
        }
    }

    // Add a PT_LOAD that maps the moved program header table (required for dynamic binaries).
    // IMPORTANT: For PIE/ET_DYN, mapping at vaddr==new_phoff can overlap existing LOADs.
    // So we map the phdr table at a fresh, high vaddr range while keeping vaddr%PAGE == offset%PAGE.
    uint64_t max_vend = 0;
    for (int i = 0; i < phnum; i++) {
        if (dst[i].p_type != PT_LOAD) continue;
        uint64_t end = dst[i].p_vaddr + dst[i].p_memsz;
        if (end > max_vend) max_vend = end;
    }
    uint64_t off_mod = (uint64_t)(new_phoff % PAGE);
    uint64_t phdr_vpage = u64_align_up(max_vend, PAGE);
    uint64_t phdr_vaddr = phdr_vpage + off_mod;
    if (cur_phnum >= new_phnum) {
        fprintf(stderr, "Error: no space for phdr_load\n");
        free(out);
        free(data);
        return 1;
    }
    Elf64_Phdr phdr_load;
    memset(&phdr_load, 0, sizeof(phdr_load));
    phdr_load.p_type = PT_LOAD;
    phdr_load.p_flags = PF_R;
    phdr_load.p_offset = new_phoff;
    phdr_load.p_vaddr = phdr_vaddr;
    phdr_load.p_paddr = phdr_vaddr;
    phdr_load.p_filesz = (uint64_t)(cur_phnum + 1) * sizeof(Elf64_Phdr);
    phdr_load.p_memsz = phdr_load.p_filesz;
    phdr_load.p_align = PAGE;
    dst[cur_phnum] = phdr_load;
    int phdr_load_index = cur_phnum;
    cur_phnum++;
    cur_load++;

    // If PT_PHDR exists (common for PIE), update it to the new in-memory phdr location.
    uint64_t phdr_bytes = (uint64_t)cur_phnum * sizeof(Elf64_Phdr);
    for (int i = 0; i < cur_phnum; i++) {
        if (dst[i].p_type == PT_PHDR) {
            dst[i].p_offset = new_phoff;
            dst[i].p_vaddr = phdr_vaddr;
            dst[i].p_paddr = phdr_vaddr;
            dst[i].p_filesz = phdr_bytes;
            dst[i].p_memsz = phdr_bytes;
            dst[i].p_align = 8;
        }
    }

    // Obfuscation-style tweak: for every executable PT_LOAD (except our own added PT_LOAD(s)),
    // set p_filesz to the nearest-lower page boundary, with a minimum of 1.
    for (int i = 0; i < cur_phnum; i++) {
        if (dst[i].p_type != PT_LOAD) continue;
        if ((dst[i].p_flags & PF_X) == 0) continue;
        if (i == phdr_load_index) continue; // don't touch our phdr-mapping PT_LOAD

        uint64_t m = dst[i].p_memsz;
        uint64_t new_filesz;
        if (m < PAGE) new_filesz = 1;
        else new_filesz = m & ~(PAGE - 1); // round down to page boundary
        if (new_filesz > m) new_filesz = m;
        dst[i].p_filesz = new_filesz;
    }

    // Update ELF header to point to new phdr table. Keep phnum as the actual number we emitted.
    Elf64_Ehdr *out_ehdr = (Elf64_Ehdr *)out;
    out_ehdr->e_phoff = new_phoff;
    out_ehdr->e_phnum = (uint16_t)cur_phnum;

    FILE *fout = fopen(argv[2], "wb");
    if (!fout) { perror("fopen out"); free(out); free(data); return 1; }
    size_t final_size = new_phoff + (size_t)cur_phnum * sizeof(Elf64_Phdr);
    if (fwrite(out, 1, final_size, fout) != final_size) { perror("fwrite"); fclose(fout); free(out); free(data); return 1; }
    fclose(fout);
    chmod(argv[2], 0755);

    printf("Moved phdrs to 0x%lx, PT_LOAD=%d (limit %d), total phnum=%d\n",
           (unsigned long)new_phoff, cur_load, LOAD_LIMIT, cur_phnum);
    free(out);
    free(data);
    return 0;
}
