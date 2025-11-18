# Minimal x86-64 ELF Loader (Linux)

This project is a minimal dynamic ELF loader for 64-bit Linux, written in C.

It can:

- Load both ET_EXEC and ET_DYN (PIE / shared objects).
- Manually map all `PT_LOAD` segments with `mmap`.
- Parse the `PT_DYNAMIC` segment and handle:
  - `DT_STRTAB`, `DT_SYMTAB`, `DT_SYMENT`
  - `DT_RELA`, `DT_RELASZ`, `DT_RELAENT`
  - `DT_JMPREL`, `DT_PLTRELSZ`, `DT_PLTREL`
  - `DT_NEEDED`
- Apply a subset of x86-64 relocations:
  - `R_X86_64_RELATIVE`
  - `R_X86_64_GLOB_DAT`
  - `R_X86_64_JUMP_SLOT`
  - `R_X86_64_64`
- Recursively load non-system `DT_NEEDED` libraries and relocate them.
- Resolve symbols either:
  - From already loaded objects (main + DT_NEEDED), or
  - Via the hosts dynamic linker using `dlsym(RTLD_DEFAULT, etc)`.
- Locate `main` via the ELF symbol table and call it directly.

System libs like `libc.so.6` and `ld-linux-x86-64.so.2` are deliberately not relocated by this loader, instead, they are left to the host loader and looked up via `dlsym`.

- This is a toy loader, not a replacement for `ld-linux`.

---

## Project Layout

.
├── main.c        # CLI, loads the main ELF, kicks everything off, calls main()
├── loader.c      # ELF header / program header parsing, PT_LOAD mapping, DT_NEEDED handling
├── reloc.c       # Relocation logic, symbol resolution, GOT/PLT checks
├── loader.h      # Common structs, constants, global declarations, function prototypes
├── Makefile      # Build rules (uses gcc and -ldl)
└── README.md

