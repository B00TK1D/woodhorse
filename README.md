# woodhorse

ELF obfuscator that exploits the fact that the kernel does not in fact zero out gaps between file_size and mem_size in non-writable PT_LOAD segments (but basically all decompilers do).

## Usage

```
gcc woodhorse.c -o woodhorse
./woodhorse <input_elf> <output_elf>
```
