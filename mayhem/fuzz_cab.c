/* Single-file InstallShield cabinet (header inside data1.cab), parsed and extracted in memory. */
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
  memio_add("data1.cab", data, size);
  Unshield* u = unshield_open2("data1.cab", &memio_callbacks, NULL);
  if (!u) return 0;
  memio_exercise(u, 0);
  unshield_close(u);
  return 0;
}
