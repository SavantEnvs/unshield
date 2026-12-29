/* Single-file setup.exe: the library finds the embedded cabinets (lib/setup.c) and reads them. */
#include "memio.h"

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
  (void)argc; (void)argv;
  unshield_set_log_level(UNSHIELD_LOG_LEVEL_LOWEST);
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  memio_reset();
  memio_add("setup.exe", data, size);
  Unshield* u = unshield_open2("setup.exe", &memio_callbacks, NULL);
  if (!u) return 0;
  memio_exercise(u, 0);
  unshield_close(u);
  return 0;
}
