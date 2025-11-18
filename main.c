#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h> 
#include <fcntl.h>
#include <errno.h>

#include "loader.h"

int main(int argc, char **argv){
    if (argc != 2) {
        fprintf(stderr, "usage: %s <elf file>\n", argv[0]);
        return 1;
    }

    int fd = open(argv[1], O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "open(%s) failed: %s\n", argv[1], strerror(errno));
        return 1;
    }

    struct LoadedObject main_obj;
    memset(&main_obj, 0, sizeof(main_obj));

    if (load_object(argv[1], &main_obj) != 0) {
        fprintf(stderr, "failed to load main ELF\n");
        close(fd);
        return 1;
    }

    register_object(&main_obj);

    load_needed_libraries(&main_obj);

    if (apply_relocations(&main_obj) != 0) {
        fprintf(stderr,
                "fatal: unsupported relocations in main object %s - "
                "this binary is not supported by this loader\n",
                main_obj.name ? main_obj.name : "<main>");
        close(fd);
        return 1;
    }

    check_puts_got(&main_obj);

    Elf64_Addr main_addr = find_main_in_symtab(fd, main_obj.base);
    if (!main_addr) {
        fprintf(stderr, "could not find main() in ELF (maybe stripped?)\n");
    } else {
        printf("Calling main() at %p\n", (void*)main_addr);

        int (*entry)(int, char **, char **) = (int (*)(int, char **, char **))main_addr;

        int   prog_argc  = 1;
        char *prog_argv[] = { argv[1], NULL };
        char **prog_envp = NULL;

        int ret = entry(prog_argc, prog_argv, prog_envp);
        printf("Program returned %d\n", ret);
    }

    if (main_obj.phdrs)
        free(main_obj.phdrs);
    if (main_obj.name)
        free(main_obj.name);

    close(fd);
    return 0;
}

Elf64_Addr find_main_in_symtab(int fd, Elf64_Addr base){
    Elf64_Ehdr ehdr;
    if (read(fd, &ehdr, sizeof(ehdr)) != sizeof(ehdr)) {
        fprintf(stderr, "read ELF header failed: %s\n", strerror(errno));
        return 0;
    }

    size_t sh_size = ehdr.e_shnum * sizeof(Elf64_Shdr);
    Elf64_Shdr *shdrs = malloc(sh_size);
    if (!shdrs) {
        fprintf(stderr, "malloc(shdrs) failed\n");
        return 0;
    }

    if (lseek(fd, ehdr.e_shoff, SEEK_SET) == -1) {
        fprintf(stderr, "lseek shoff failed: %s\n", strerror(errno));
        free(shdrs);
        return 0;
    }

    if (read(fd, shdrs, sh_size) != (ssize_t)sh_size) {
        fprintf(stderr, "read shdrs failed: %s\n", strerror(errno));
        free(shdrs);
        return 0;
    }

    Elf64_Shdr *symtab_sh = NULL;
    Elf64_Shdr *strtab_sh = NULL;

    for (size_t i = 0; i < ehdr.e_shnum; i++) {
        if (shdrs[i].sh_type == SHT_SYMTAB) {
            symtab_sh = &shdrs[i];
            if (symtab_sh->sh_link >= ehdr.e_shnum) {
                fprintf(stderr, "bad sh_link in symtab\n");
                free(shdrs);
                return 0;
            }
            strtab_sh = &shdrs[symtab_sh->sh_link];
            break;
        }
    }

    if (!symtab_sh || !strtab_sh) {
        fprintf(stderr, "no SHT_SYMTAB found (binary probably stripped)\n");
        free(shdrs);
        return 0;
    }

    char *strtab = malloc(strtab_sh->sh_size);
    if (!strtab) {
        fprintf(stderr, "malloc(strtab) failed\n");
        free(shdrs);
        return 0;
    }
    if (pread(fd, strtab, strtab_sh->sh_size, strtab_sh->sh_offset) != (ssize_t)strtab_sh->sh_size) {
        fprintf(stderr, "pread strtab failed: %s\n", strerror(errno));
        free(strtab);
        free(shdrs);
        return 0;
    }

    size_t nsyms = symtab_sh->sh_size / sizeof(Elf64_Sym);
    Elf64_Sym *syms = malloc(symtab_sh->sh_size);
    if (!syms) {
        fprintf(stderr, "malloc(syms) failed\n");
        free(strtab);
        free(shdrs);
        return 0;
    }
    if (pread(fd, syms, symtab_sh->sh_size, symtab_sh->sh_offset) != (ssize_t)symtab_sh->sh_size) {
        fprintf(stderr, "pread syms failed: %s\n", strerror(errno));
        free(syms);
        free(strtab);
        free(shdrs);
        return 0;
    }

    Elf64_Addr result = 0;
    for (size_t i = 0; i < nsyms; i++) {
        char *name = strtab + syms[i].st_name;
        if (strcmp(name, "main") == 0 && syms[i].st_shndx != SHN_UNDEF) {
            result = base + syms[i].st_value;
            break;
        }
    }

    free(syms);
    free(strtab);
    free(shdrs);
    return result;
}
