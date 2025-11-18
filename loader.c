#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <errno.h>

#include "loader.h"

struct LoadedObject *loaded_obj[MAX_OBJECTS];
size_t loaded_obj_count = 0;

void register_object(struct LoadedObject *obj) {
    if (loaded_obj_count >= MAX_OBJECTS) {
        fprintf(stderr, "Too many loaded objects (MAX_OBJECTS=%d)\n", MAX_OBJECTS);
        return;
    }
    loaded_obj[loaded_obj_count++] = obj;
}

int is_already_loaded(const char *name) {
    for (size_t i = 0; i < loaded_obj_count; i++) {
        if (!loaded_obj[i] || !loaded_obj[i]->name)
            continue;

        char *nm = loaded_obj[i]->name;
        char *base = strrchr(nm, '/');
        if (base) nm = base + 1;

        if (strcmp(nm, name) == 0)
            return 1;
    }
    return 0;
}

void parse_dynamic(struct DynamicInfo *di, Elf64_Dyn *dyn, Elf64_Addr base){
    memset(di, 0, sizeof(*di));

    for (Elf64_Dyn *d = dyn; d->d_tag != DT_NULL; d++) {
        switch (d->d_tag) {
        case DT_STRTAB:
            di->strtab = (char*)(base + d->d_un.d_ptr); break;
        case DT_SYMTAB:
            di->symtab = (Elf64_Sym*)(base + d->d_un.d_ptr); break;
        case DT_SYMENT:
            di->syment = d->d_un.d_val; break;
        case DT_RELA:
            di->rela = (Elf64_Rela*)(base + d->d_un.d_ptr); break;
        case DT_RELASZ:
            di->relasz = d->d_un.d_val; break;
        case DT_RELAENT:
            di->relaent = d->d_un.d_val; break;
        case DT_JMPREL:
            di->jmprel = (Elf64_Rela*)(base + d->d_un.d_ptr); break;
        case DT_PLTRELSZ:
            di->pltrelsz = d->d_un.d_val; break;
        case DT_PLTREL:
            di->pltreltype = d->d_un.d_val; break;
        case DT_NEEDED:
            if (di->needed_count < MAX_NEEDED) {
                di->needed_libraries[di->needed_count++] = d->d_un.d_val;
            } break;
        }
    }

    printf("\nDynamic section (from PT_DYNAMIC):\n");
    printf("  STRTAB  = %p\n", (void*)di->strtab);
    printf("  SYMTAB  = %p, SYMENT = %zu\n",
           (void*)di->symtab, di->syment);
    printf("  RELA    = %p, RELASZ = %zu, RELAENT = %zu\n",
           (void*)di->rela, di->relasz, di->relaent);
    printf("  JMPREL  = %p, PLTRELSZ = %zu, PLTREL = %zu\n",
           (void*)di->jmprel, di->pltrelsz, di->pltreltype);

    if (di->strtab && (di->needed_count > 0)){
        printf("  NEEDED libraries:\n");
        for (size_t i = 0; i < di->needed_count; i++) {
            char *name = di->strtab + di->needed_libraries[i];
            printf("    [%zu] %s\n", i, name);
        }
    }
}

int load_object(char *path, struct LoadedObject *obj){
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "open(%s) failed: %s\n", path, strerror(errno));
        return -1;
    }

    Elf64_Ehdr ehdr;
    ssize_t n = read(fd, &ehdr, sizeof(ehdr));
    if (n != (ssize_t)sizeof(ehdr)) {
        fprintf(stderr, "failed to read ELF header of %s: %s\n",
                path, (n < 0) ? strerror(errno) : "short read");
        close(fd);
        return -1;
    }

    if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0) {
        fprintf(stderr, "%s is not an ELF file\n", path);
        close(fd);
        return -1;
    }

    if (ehdr.e_type != ET_DYN && ehdr.e_type != ET_EXEC) {
        fprintf(stderr, "%s: unsupported e_type %u (only ET_EXEC / ET_DYN)\n",
                path, ehdr.e_type);
        close(fd);
        return -1;
    }

    size_t ph_size = ehdr.e_phnum * sizeof(Elf64_Phdr);
    Elf64_Phdr *phdrs = malloc(ph_size);
    if (!phdrs) {
        fprintf(stderr, "malloc(phdrs) failed\n");
        close(fd);
        return -1;
    }

    if (lseek(fd, ehdr.e_phoff, SEEK_SET) == -1) {
        fprintf(stderr, "lseek to e_phoff failed: %s\n", strerror(errno));
        free(phdrs);
        close(fd);
        return -1;
    }

    n = read(fd, phdrs, ph_size);
    if (n != (ssize_t)ph_size) {
        fprintf(stderr, "failed to read program headers of %s: %s\n",
                path, (n < 0) ? strerror(errno) : "short read");
        free(phdrs);
        close(fd);
        return -1;
    }

    ssize_t page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) {
        fprintf(stderr, "failed to get page size\n");
        free(phdrs);
        close(fd);
        return -1;
    }

    size_t dynsym_count = 0;

    if (ehdr.e_shoff != 0 && ehdr.e_shnum > 0 && ehdr.e_shentsize == sizeof(Elf64_Shdr)) {
        size_t sh_size = ehdr.e_shnum * sizeof(Elf64_Shdr);
        Elf64_Shdr *shdrs = malloc(sh_size);
        if (!shdrs) {
            fprintf(stderr, "malloc(shdrs) failed\n");
            free(phdrs);
            close(fd);
            return -1;
        }

        if (lseek(fd, ehdr.e_shoff, SEEK_SET) == -1) {
            fprintf(stderr, "lseek to e_shoff failed: %s\n", strerror(errno));
            free(shdrs);
            free(phdrs);
            close(fd);
            return -1;
        }

        if (read(fd, shdrs, sh_size) != (ssize_t)sh_size) {
            fprintf(stderr, "failed to read section headers of %s: %s\n",
                    path, strerror(errno));
            free(shdrs);
            free(phdrs);
            close(fd);
            return -1;
        }

        for (size_t i = 0; i < ehdr.e_shnum; i++) {
            if (shdrs[i].sh_type == SHT_DYNSYM) {
                if (shdrs[i].sh_entsize == 0 || shdrs[i].sh_entsize != sizeof(Elf64_Sym))
                    break;
                dynsym_count = shdrs[i].sh_size / shdrs[i].sh_entsize;
                break;
            }
        }
        free(shdrs);
    }

    int is_dynamic = (ehdr.e_type == ET_DYN);
    Elf64_Addr base = 0;

    Elf64_Addr min_vaddr = (Elf64_Addr)-1;
    Elf64_Addr max_vaddr = 0;

    if (is_dynamic) {
        for (size_t i = 0; i < ehdr.e_phnum; i++) {
            Elf64_Phdr *ph = &phdrs[i];
            if ((ph->p_type != PT_LOAD) || (ph->p_memsz == 0))
                continue;

            if (ph->p_vaddr < min_vaddr)
                min_vaddr = ph->p_vaddr;

            Elf64_Addr end = ph->p_vaddr + ph->p_memsz;
            if (end > max_vaddr)
                max_vaddr = end;
        }

        if (min_vaddr == (Elf64_Addr)-1) {
            fprintf(stderr, "%s has no PT_LOAD segments\n", path);
            free(phdrs);
            close(fd);
            return -1;
        }

        Elf64_Addr min_aligned = (min_vaddr / page_size) * page_size;
        Elf64_Addr max_aligned = ((max_vaddr + page_size - 1) / page_size) * page_size;
        size_t total_size = max_aligned - min_aligned;

        void *reserve = mmap(NULL,
                             total_size,
                             PROT_NONE,
                             MAP_PRIVATE | MAP_ANONYMOUS,
                             -1, 0);
        if (reserve == MAP_FAILED) {
            fprintf(stderr, "mmap reserve failed: %s\n", strerror(errno));
            free(phdrs);
            close(fd);
            return -1;
        }

        base = (Elf64_Addr)reserve - min_aligned;
    } else {
        base = 0;
    }

    for (size_t i = 0; i < ehdr.e_phnum; i++) {
        Elf64_Phdr *ph = &phdrs[i];

        if ((ph->p_type != PT_LOAD) || (ph->p_memsz == 0))
            continue;

        Elf64_Addr seg_start = ph->p_vaddr;
        Elf64_Addr seg_end   = ph->p_vaddr + ph->p_memsz;

        Elf64_Addr map_start = (seg_start / page_size) * page_size;
        Elf64_Addr map_end   = ((seg_end + page_size - 1) / page_size) * page_size;
        size_t map_size = map_end - map_start;

        int prot = 0;
        if (ph->p_flags & PF_R) prot |= PROT_READ;
        if (ph->p_flags & PF_W) prot |= PROT_WRITE;
        if (ph->p_flags & PF_X) prot |= PROT_EXEC;

        Elf64_Addr seg_map_addr  = base + map_start;
        Elf64_Addr seg_data_addr = base + ph->p_vaddr;

        void *addr = mmap((void *)seg_map_addr,
                          map_size,
                          prot | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                          -1, 0);
        if (addr == MAP_FAILED) {
            fprintf(stderr, "mmap PT_LOAD failed: %s\n", strerror(errno));
            free(phdrs);
            close(fd);
            return -1;
        }

        n = pread(fd, (void *)seg_data_addr, ph->p_filesz, ph->p_offset);
        if (n != (ssize_t)ph->p_filesz) {
            fprintf(stderr, "failed to read segment %zu of %s: %s\n",
                    i, path, (n < 0) ? strerror(errno) : "short read");
            free(phdrs);
            close(fd);
            return -1;
        }

        if (ph->p_memsz > ph->p_filesz) {
            size_t bss_size = ph->p_memsz - ph->p_filesz;
            memset((void*)(seg_data_addr + ph->p_filesz), 0, bss_size);
        }

        if (!(ph->p_flags & PF_W)) {
            if (mprotect((void *)seg_map_addr, map_size, prot) == -1) {
                fprintf(stderr, "mprotect failed: %s\n", strerror(errno));
                free(phdrs);
                close(fd);
                return -1;
            }
        }

        printf("  [%s] mapped PT_LOAD %zu at 0x%lx (size %zu)\n",
               is_dynamic ? "dyn" : "exec",
               i, (unsigned long)seg_map_addr, map_size);
    }

    obj->name = strdup(path);
    obj->base  = base;
    obj->ehdr  = ehdr;
    obj->phdrs = phdrs;

    for (size_t i = 0; i < ehdr.e_phnum; i++) {
        Elf64_Phdr *ph = &phdrs[i];
        if (ph->p_type == PT_DYNAMIC) {
            parse_dynamic(&obj->di, (Elf64_Dyn*)(base + ph->p_vaddr), base);
            obj->di.dynsym_count = dynsym_count;
            break;
        }
        if (i == (size_t)ehdr.e_phnum - 1)
            fprintf(stderr, "%s has no PT_DYNAMIC (weird for a shared lib / PIE)\n", path);
    }

    close(fd);
    return 0;
}

int find_library(const char *name, char *out, size_t out_sz){
    const char *path[] = {
        "./",
        "/lib/x86_64-linux-gnu/",
        "/usr/lib/x86_64-linux-gnu/",
        "/lib/",
        "/usr/lib/",
        NULL
    };

    for (size_t i = 0; path[i]; i++) {
        int n = snprintf(out, out_sz, "%s%s", path[i], name);
        if (n < 0 || (size_t)n >= out_sz)
            continue;
        if (access(out, R_OK) == 0)
            return 1;
    }
    return 0;
}

void load_needed_libraries(struct LoadedObject *obj){
    struct DynamicInfo *di = &obj->di;
    if (!di->strtab || di->needed_count == 0)
        return;

    for (size_t i = 0; i < di->needed_count; i++) {
        char *name = di->strtab + di->needed_libraries[i];
        if (!name || !*name)
            continue;

        if (strncmp(name, "libc.so", 7) == 0 || strncmp(name, "ld-linux", 8) == 0){
            printf("  [deps] using host loader for system lib %s\n", name);
            continue;
        }

        if (is_already_loaded(name)) {
            printf("  [deps] %s already loaded\n", name);
            continue;
        }

        char path[PATH_MAX];
        if (!find_library(name, path, sizeof(path))) {
            fprintf(stderr, "  [deps] WARNING: cannot locate %s on disk\n", name);
            continue;
        }

        printf("  [deps] loading %s -> %s\n", name, path);

        struct LoadedObject *lib = calloc(1, sizeof(*lib));
        if (!lib) {
            fprintf(stderr, "malloc(LoadedObject) failed\n");
            continue;
        }

        if (load_object(path, lib) != 0) {
            fprintf(stderr, "  [deps] failed to load %s\n", path);
            free(lib);
            continue;
        }

        register_object(lib);
        if (apply_relocations(lib) != 0){
            fprintf(stderr,
                    "  [deps] fatal: unsupported relocations in %s – "
                    "cannot continue\n",
                    lib->name ? lib->name : path);
            exit(1);
        }
        load_needed_libraries(lib);
    }
}

Elf64_Addr lookup_symbol_in_loaded(const char *name) {
    if (!name || !*name)
        return 0;

    for (size_t i = 0; i < loaded_obj_count; i++) {
        struct LoadedObject *obj = loaded_obj[i];
        if (!obj)
            continue;

        struct DynamicInfo *di = &obj->di;
        if (!di->symtab || !di->strtab || !di->dynsym_count)
            continue;

        for (size_t j = 0; j < di->dynsym_count; j++) {
            Elf64_Sym *sym = &di->symtab[j];
            if (sym->st_name == 0 && sym->st_value == 0 && sym->st_size == 0 && j > 0)
                break;

            char *sname = di->strtab + sym->st_name;
            if (!sname || !*sname)
                continue;

            if (strcmp(sname, name) == 0 && sym->st_shndx != SHN_UNDEF) {
                return obj->base + sym->st_value;
            }
        }
    }
    return 0;
}
