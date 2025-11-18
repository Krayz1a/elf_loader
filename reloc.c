#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>

#include "loader.h"

void dump_relocations(char *label, struct DynamicInfo *di){
    printf("\nRelocations for %s (.rela.dyn):\n", label);

    if (!di->rela || di->relasz == 0 || di->relaent == 0) {
        printf("  (no RELA relocations)\n");
    } else {
        size_t count = di->relasz / di->relaent;
        for (size_t i = 0; i < count; i++) {
            Elf64_Rela *r = (Elf64_Rela*)((char*)di->rela + i * di->relaent);

            size_t sym_idx = ELF64_R_SYM(r->r_info);
            size_t r_type  = ELF64_R_TYPE(r->r_info);

            char *sym_name = "";
            if (sym_idx != 0 && di->symtab && di->strtab) {
                Elf64_Sym *sym = &di->symtab[sym_idx];
                sym_name = di->strtab + sym->st_name;
            }

            printf("  [%zu] offset=0x%lx, type=%u, sym=%zu (%s), addend=%ld\n",
                   i,
                   (unsigned long)r->r_offset,
                   (unsigned)r_type,
                   sym_idx,
                   sym_name,
                   (long)r->r_addend);
        }
    }

    printf("\nPLT relocations for %s (.rela.plt / JMPREL):\n", label);

    if (!di->jmprel || di->pltrelsz == 0 || di->relaent == 0) {
        printf("  (no PLT relocations)\n");
    } else {
        size_t count = di->pltrelsz / di->relaent;
        for (size_t i = 0; i < count; i++) {
            Elf64_Rela *r = (Elf64_Rela*)((char*)di->jmprel + i * di->relaent);

            size_t sym_idx = ELF64_R_SYM(r->r_info);
            size_t r_type  = ELF64_R_TYPE(r->r_info);

            char *sym_name = "";
            if (sym_idx != 0 && di->symtab && di->strtab) {
                Elf64_Sym *sym = &di->symtab[sym_idx];
                sym_name = di->strtab + sym->st_name;
            }

            printf("  [PLT %zu] offset=0x%lx, type=%u, sym=%zu (%s), addend=%ld\n",
                   i,
                   (unsigned long)r->r_offset,
                   (unsigned)r_type,
                   sym_idx,
                   sym_name,
                   (long)r->r_addend);
        }
    }
}

Elf64_Addr resolve_symbol(struct LoadedObject *obj, size_t sym_index){
    Elf64_Sym *sym  = &obj->di.symtab[sym_index];
    char *name = obj->di.strtab + sym->st_name;

    Elf64_Addr addr = lookup_symbol_in_loaded(name);
    if (addr != 0)
        return addr;

    void *h = dlsym(RTLD_DEFAULT, name);
    if (!h) {
        size_t bind = ELF64_ST_BIND(sym->st_info);

        if (bind == STB_WEAK) {
            return 0;
        }

        fprintf(stderr, "symbol not found: %s\n", name);
        exit(1);
    }
    return (Elf64_Addr)h;
}

int apply_relocations(struct LoadedObject *obj){
    int had_error = 0;
    struct DynamicInfo *di = &obj->di;

    if (di->rela && di->relasz) {
        size_t count = di->relasz / sizeof(Elf64_Rela);
        for (size_t i = 0; i < count; i++) {
            Elf64_Rela *r = &di->rela[i];
            Elf64_Addr *where = (Elf64_Addr*)(obj->base + r->r_offset);
            size_t type = ELF64_R_TYPE(r->r_info);
            size_t sym  = ELF64_R_SYM(r->r_info);

            switch (type) {
            case R_X86_64_RELATIVE:
                *where = obj->base + r->r_addend;
                break;

            case R_X86_64_GLOB_DAT:
            case R_X86_64_JUMP_SLOT:
            case R_X86_64_64: {
                Elf64_Addr sym_addr = resolve_symbol(obj, sym);
                *where = sym_addr + r->r_addend;
                break;
            }

            default:
                fprintf(stderr,
                        "[reloc] unsupported relocation type %zu "
                        "at offset 0x%lx in object %s (.rela.dyn)\n",
                        type,
                        (unsigned long)r->r_offset,
                        obj->name ? obj->name : "<unnamed>");
                had_error = 1;
                break;
            }
        }
    }

    if (di->jmprel && di->pltrelsz) {
        size_t count = di->pltrelsz / sizeof(Elf64_Rela);
        for (size_t i = 0; i < count; i++) {
            Elf64_Rela *r = &di->jmprel[i];
            Elf64_Addr *where = (Elf64_Addr*)(obj->base + r->r_offset);
            size_t type = ELF64_R_TYPE(r->r_info);
            size_t sym  = ELF64_R_SYM(r->r_info);

            if (type != R_X86_64_JUMP_SLOT) {
                fprintf(stderr,
                        "[reloc] unsupported PLT relocation type %zu "
                        "at offset 0x%lx in object %s (.rela.plt)\n",
                        type,
                        (unsigned long)r->r_offset,
                        obj->name ? obj->name : "<unnamed>");
                had_error = 1;
                continue;
            }

            Elf64_Addr sym_addr = resolve_symbol(obj, sym);
            *where = sym_addr + r->r_addend;
        }
    }

    if (had_error) {
        fprintf(stderr,
                "[reloc] fatal: unsupported relocation(s) in object %s\n",
                obj->name ? obj->name : "<unnamed>");
        return -1;
    }

    return 0;
}

void check_puts_got(struct LoadedObject *obj){
    struct DynamicInfo *di = &obj->di;
    if (!di->jmprel || di->pltrelsz == 0 || di->relaent == 0) {
        printf("No PLT relocations, nothing to check\n");
        return;
    }

    size_t count = di->pltrelsz / di->relaent;
    for (size_t i = 0; i < count; i++) {
        Elf64_Rela *r = (Elf64_Rela *)((char *)di->jmprel + i * di->relaent);

        size_t sym_idx = ELF64_R_SYM(r->r_info);
        Elf64_Sym *sym = &di->symtab[sym_idx];
        char *name = di->strtab + sym->st_name;

        if (strcmp(name, "puts") == 0) {
            Elf64_Addr *slot = (Elf64_Addr*)(obj->base + r->r_offset);
            void *real_puts = dlsym(RTLD_DEFAULT, "puts");

            printf("GOT[puts]   = %p\n", (void*)*slot);
            printf("&puts (libc)= %p\n", real_puts);
            return;
        }
    }

    printf("No PLT relocation for puts found\n");
}
