#ifndef LOADER_H
#define LOADER_H

#include <elf.h>
#include <stddef.h>

#define MAX_NEEDED  16
#define MAX_OBJECTS 32
#define PATH_MAX    4096

struct DynamicInfo {
    char *strtab; // DT_STRTAB
    Elf64_Sym *symtab; // DT_SYMTAB
    size_t syment; // DT_SYMENT

    size_t dynsym_count;

    Elf64_Rela *rela; // DT_RELA
    size_t      relasz; // DT_RELASZ
    size_t      relaent; // DT_RELAENT

    Elf64_Rela *jmprel; // DT_JMPREL (PLT relocations)
    size_t pltrelsz; // DT_PLTRELSZ
    size_t pltreltype; // DT_PLTREL (RELA vs REL)

    Elf64_Word needed_libraries[MAX_NEEDED]; // offsets into strtab for DT_NEEDED
    size_t needed_count;
};

struct LoadedObject {
    char *name;
    Elf64_Addr base; // load base (0 for ET_EXEC, non-zero for ET_DYN)
    Elf64_Ehdr ehdr; // copy of ELF header
    Elf64_Phdr *phdrs; // array of program headers
    struct DynamicInfo di; // parsed PT_DYNAMIC info
};

/* Global object list */
extern struct LoadedObject *loaded_obj[MAX_OBJECTS];
extern size_t loaded_obj_count;

/* Registration / lookup */
void register_object(struct LoadedObject *obj);
int is_already_loaded(const char *name);
Elf64_Addr lookup_symbol_in_loaded(const char *name);

/* Core loading / dynamic section parsing */
void parse_dynamic(struct DynamicInfo *di, Elf64_Dyn *dyn, Elf64_Addr base);
int load_object(char *path, struct LoadedObject *obj);

/* Dependencies */
int find_library(const char *name, char *out, size_t out_sz);
void load_needed_libraries(struct LoadedObject *obj);

/* Relocations and symbols */
int apply_relocations(struct LoadedObject *obj);
Elf64_Addr resolve_symbol(struct LoadedObject *obj, size_t sym_index);
void dump_relocations(char *label, struct DynamicInfo *di);
void check_puts_got(struct LoadedObject *obj);

/* find main */
Elf64_Addr find_main_in_symtab(int fd, Elf64_Addr base);

#endif
