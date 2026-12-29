/* Split cabinet: data1.hdr (the file table) + data1.cab (the data). Input layout: u16 LE length of
   the header file, the header file, then the cabinet. */
#include "memio.h"

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
  (void)argc; (void)argv;
  unshield_set_log_level(UNSHIELD_LOG_LEVEL_LOWEST);
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  if (size < 2) return -1;
  size_t hdr = data[0] | (data[1] << 8);
  if (hdr > size - 2) return -1;
  memio_reset();
  memio_add("data1.hdr", data + 2, hdr);
  memio_add("data1.cab", data + 2 + hdr, size - 2 - hdr);
  Unshield* u = unshield_open2("data1.cab", &memio_callbacks, NULL);
  if (!u) return 0;
  memio_exercise(u, 0);
  unshield_close(u);
  return 0;
}
