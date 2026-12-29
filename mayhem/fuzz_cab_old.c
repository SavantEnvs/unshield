/* Cabinet opened with a forced major version and extracted with the chosen method.
   Input layout: byte 0 = method (0 save, 1 save_old, 2 save_raw; others rejected),
   byte 1 = forced version (signed; -1 = detect from the header), then the cabinet. */
#include "memio.h"

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
  (void)argc; (void)argv;
  unshield_set_log_level(UNSHIELD_LOG_LEVEL_LOWEST);
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  if (size < 2 || data[0] > 2) return -1;
  int mode = data[0];
  int version = (int8_t)data[1];
  memio_reset();
  memio_add("data1.cab", data + 2, size - 2);
  Unshield* u = unshield_open2_force_version("data1.cab", version, &memio_callbacks, NULL);
  if (!u) return 0;
  memio_exercise(u, mode);
  unshield_close(u);
  return 0;
}
