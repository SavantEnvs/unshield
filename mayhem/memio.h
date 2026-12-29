/* In-memory IO for libunshield (UnshieldIoCallbacks): the fuzz input is the only "file system".
   A few virtual files are visible at a time; writes go to a sink. State is reset per input by
   memio_set(). */
#ifndef MAYHEM_MEMIO_H
#define MAYHEM_MEMIO_H

#include <dirent.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <libunshield.h>

#define MEMIO_MAX_FILES 4

typedef struct { const char* name; const uint8_t* data; size_t size; } MemFile;
typedef struct { const MemFile* file; size_t pos; int writing; } MemHandle;
typedef struct { size_t next; struct dirent entry; } MemDir;

static MemFile memio_files[MEMIO_MAX_FILES];
static unsigned memio_count;

static void memio_reset(void) { memio_count = 0; }
static void memio_add(const char* name, const uint8_t* data, size_t size)
{
  memio_files[memio_count].name = name;
  memio_files[memio_count].data = data;
  memio_files[memio_count].size = size;
  memio_count++;
}

static const char* memio_base(const char* path)
{
  const char* slash = strrchr(path, '/');
  return slash ? slash + 1 : path;
}

static void* memio_fopen(const char* filename, const char* modes, void* userdata)
{
  (void)userdata;
  MemHandle* h = calloc(1, sizeof(*h));
  if (!h) return NULL;
  if (modes[0] == 'w')
  {
    h->writing = 1;
    return h;
  }
  const char* base = memio_base(filename);
  for (unsigned i = 0; i < memio_count; i++)
    if (!strcasecmp(base, memio_files[i].name))
    {
      h->file = &memio_files[i];
      return h;
    }
  free(h);
  return NULL;
}

static int memio_fseek(void* file, long offset, int whence, void* userdata)
{
  (void)userdata;
  MemHandle* h = file;
  if (h->writing) return 0;
  long base = whence == SEEK_SET ? 0 : whence == SEEK_CUR ? (long)h->pos : (long)h->file->size;
  long target = base + offset;
  if (target < 0) return -1;
  h->pos = (size_t)target;
  return 0;
}

static long memio_ftell(void* file, void* userdata)
{
  (void)userdata;
  return (long)((MemHandle*)file)->pos;
}

static size_t memio_fread(void* ptr, size_t size, size_t n, void* file, void* userdata)
{
  (void)userdata;
  MemHandle* h = file;
  if (h->writing || !size || !n || h->pos >= h->file->size) return 0;
  size_t avail = h->file->size - h->pos;
  size_t items = avail / size;
  if (items > n) items = n;
  memcpy(ptr, h->file->data + h->pos, items * size);
  h->pos += items * size;
  return items;
}

static size_t memio_fwrite(const void* ptr, size_t size, size_t n, void* file, void* userdata)
{
  (void)ptr; (void)size; (void)file; (void)userdata;
  return n; /* sink */
}

static int memio_fclose(void* file, void* userdata)
{
  (void)userdata;
  free(file);
  return 0;
}

static void* memio_opendir(const char* name, void* userdata)
{
  (void)name; (void)userdata;
  return calloc(1, sizeof(MemDir));
}

static int memio_closedir(void* dir, void* userdata)
{
  (void)userdata;
  free(dir);
  return 0;
}

static struct dirent* memio_readdir(void* dir, void* userdata)
{
  (void)userdata;
  MemDir* d = dir;
  if (d->next >= memio_count) return NULL;
  memset(&d->entry, 0, sizeof(d->entry));
  strncpy(d->entry.d_name, memio_files[d->next++].name, sizeof(d->entry.d_name) - 1);
  return &d->entry;
}

static const UnshieldIoCallbacks memio_callbacks = {
  .fopen = memio_fopen, .fseek = memio_fseek, .ftell = memio_ftell, .fread = memio_fread,
  .fwrite = memio_fwrite, .fclose = memio_fclose, .opendir = memio_opendir,
  .closedir = memio_closedir, .readdir = memio_readdir,
};

/* Walk everything the library exposes and extract each file into the sink.
   mode 0: unshield_file_save, 1: save_old, 2: save_raw. */
#define MEMIO_MAX_SAVES 64

static void memio_exercise(Unshield* u, int mode)
{
  int i, n;
  struct tm date;

  (void)unshield_is_unicode(u);
  (void)unshield_is_old_compression(u);
  n = unshield_component_count(u);
  for (i = 0; i < n && i < 256; i++) (void)unshield_component_name(u, i);
  n = unshield_file_group_count(u);
  for (i = 0; i < n && i < 256; i++)
  {
    (void)unshield_file_group_name(u, i);
    (void)unshield_file_group_get(u, i);
  }
  n = unshield_directory_count(u);
  for (i = 0; i < n && i < 256; i++) (void)unshield_directory_name(u, i);
  n = unshield_file_count(u);
  for (i = 0; i < n && i < MEMIO_MAX_SAVES; i++)
  {
    (void)unshield_file_name(u, i);
    (void)unshield_file_directory(u, i);
    (void)unshield_file_size(u, i);
    (void)unshield_file_size_compressed(u, i);
    (void)unshield_file_flags_raw(u, i);
    (void)unshield_file_date(u, i, &date);
    if (!unshield_file_is_valid(u, i)) continue;
    if (mode == 1) unshield_file_save_old(u, i, "out");
    else if (mode == 2) unshield_file_save_raw(u, i, "out");
    else unshield_file_save(u, i, "out");
  }
}

#endif
