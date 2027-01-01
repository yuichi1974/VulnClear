#include "pb.h"
#include "pb_encode.h"
#include "pb_decode.h"
int main(void) {
 pb_byte_t bytes[16]={0};
 pb_ostream_t out=pb_ostream_from_buffer(bytes,sizeof(bytes));
 if (!pb_encode_varint(&out,123456u)) return 1;
 pb_istream_t input=pb_istream_from_buffer(bytes,out.bytes_written);
 uint64_t result=0;
 return pb_decode_varint(&input,&result) && result==123456u && input.bytes_left==0 ? 0 : 2;
}
