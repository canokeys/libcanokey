#include "support.h"

int main(void) {
 cnk_profile_t *p=test_profile(FW_4_0);cnk_operation_t *ops[4]={0};uint32_t step=0;
 uint8_t old[]={'1','2','3','4','5','6'},new_value[]={'6','5','4','3','2','1'};
 cnk_error_v1 error = {.struct_size = sizeof(error)};
 const uint8_t invalid[] = {'1','2','3','4','5','6',0xff,'7'};
 assert(cnk_piv_credential_new(p,CNK_PIV_CREDENTIAL_VERIFY_PIN,invalid,sizeof(invalid),
     NULL,0,NULL,&ops[0],&error)==CNK_INVALID_ARGUMENT);
 assert(error.kind==CNK_ERROR_INVALID_PIN && ops[0]==NULL);
 assert(cnk_piv_change_pin_new(p,old,6,new_value,6,NULL,&ops[0],NULL)==CNK_OK);
 assert(cnk_piv_change_puk_new(p,old,6,new_value,6,NULL,&ops[1],NULL)==CNK_OK);
 assert(cnk_piv_unblock_pin_new(p,old,6,new_value,6,NULL,&ops[2],NULL)==CNK_OK);
 assert(cnk_piv_logout_new(p,NULL,&ops[3],NULL)==CNK_OK);
 cnk_profile_free(p);memset(old,0,6);memset(new_value,0,6);
 for(size_t i=0;i<4;++i){
  assert(cnk_operation_start(ops[i],&step,NULL)==CNK_OK);
  const uint8_t select[]={0,0xa4,4,0,5,0xa0,0,0,3,8};expect(ops[i],select,sizeof(select));feed(ops[i],ok,2);
  if(i<3){
   uint8_t command[]={0,0x24,0,0x80,16,'1','2','3','4','5','6',0xff,0xff,'6','5','4','3','2','1',0xff,0xff};
   if(i==1)command[3]=0x81;
   if(i==2)command[1]=0x2c;
   expect(ops[i],command,sizeof(command));
   const uint8_t fail[]={0x63,0xc2};cnk_error_v1 e={0};e.struct_size=sizeof(e);
   assert(cnk_operation_advance(ops[i],fail,2,&step,&e)==CNK_PROTOCOL_ERROR);
   assert(e.reference==(i==0?CNK_REFERENCE_PIN:CNK_REFERENCE_PUK)&&e.retries_remaining==2);
  }else{const uint8_t command[]={0,0x20,0xff,0x80,0};expect(ops[i],command,sizeof(command));feed(ops[i],ok,2);}
  cnk_operation_free(ops[i]);
 }
 return 0;
}
