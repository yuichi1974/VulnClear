/* Newly authored, benign test of a public nanopb decoder operation. */
#include "pb.h"
#include "pb_decode.h"
int main(void) {
 const pb_byte_t bytes[] = {0x01};
 pb_istream_t stream=pb_istream_from_buffer(bytes,sizeof(bytes));
 return pb_skip_field(&stream, PB_WT_VARINT) && stream.bytes_left==0 ? 0 : 1;
}
