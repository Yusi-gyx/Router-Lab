#include "protocol_ospf.h"
#include "common.h"
#include "lookup.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

OspfErrorCode parse_ip(const uint8_t *packet, uint32_t len,
											 const uint8_t **lsa_start, int *lsa_num) {
	// TODO
	if(len < 40) return OspfErrorCode::ERR_PACKET_TOO_SHORT;
    int payload_length = (uint16_t)packet[4] << 8 | packet[5];
    if(len != payload_length + 40) return OspfErrorCode::ERR_BAD_LENGTH;
    if(packet[6] != 0x59) return OspfErrorCode::ERR_IPV6_NEXT_HEADER_NOT_OSPF;
    if(payload_length < 16) return OspfErrorCode::ERR_PACKET_TOO_SHORT;  
    int ospf_length = (uint16_t)packet[42] << 8 | packet[43];
	if(ospf_length != payload_length) return OspfErrorCode::ERR_BAD_LENGTH;
	if(packet[41] != OSPF_LSU) return OspfErrorCode::ERR_OSPF_NOT_LSU;
	if(payload_length - 20 < 0) return OspfErrorCode::ERR_BAD_LENGTH;
	*lsa_start = packet + 60;
	int num_of_lsas = 0;
	for(int i = 0; i < 4; ++i)
	{
		num_of_lsas <<= 8;
		num_of_lsas += packet[56 + i];
	}
	*lsa_num = num_of_lsas;
	return OspfErrorCode::SUCCESS;
}

OspfErrorCode disassemble(const uint8_t *lsa, uint16_t buf_len, uint16_t *len,
													RouterLsa *output) {
	// TODO
	if(buf_len < 20) 
		return OspfErrorCode::ERR_PACKET_TOO_SHORT;

	ospf_lsa_header lsa_header;      //建立LSA头
	lsa_header.ls_age = (uint16_t)lsa[0] << 8 | lsa[1];
	lsa_header.ls_type = (uint16_t)lsa[2] << 8 | lsa[3];
	lsa_header.link_state_id = 0;
	for(int i = 0; i < 4; ++i) 
	{
		lsa_header.link_state_id <<= 8;
		lsa_header.link_state_id += lsa[4 + i];
	}
	lsa_header.advertising_router = 0;
	for(int i = 0; i < 4; ++i)
	{
		lsa_header.advertising_router <<= 8;
		lsa_header.advertising_router += lsa[8 + i];
	}
	lsa_header.ls_sequence_number = 0;
	for(int i = 0; i < 4; ++i)
	{
		lsa_header.ls_sequence_number <<= 8;
		lsa_header.ls_sequence_number += lsa[12 + i];
	}
	lsa_header.ls_checksum = (uint16_t)lsa[16] << 8 | lsa[17];
	lsa_header.length = (uint16_t)lsa[18] << 8 | lsa[19];

	if(lsa_header.length > buf_len) 
		return OspfErrorCode::ERR_PACKET_TOO_SHORT;
	*len = lsa_header.length;
	if(lsa_header.length < 20) 
		return OspfErrorCode::ERR_LSA_LENGTH;
    //对 Fletcher Checksum 进行校验
	unsigned c0 = 0;
	unsigned c1 = 0;
	for(int i = 2; i < lsa_header.length; ++i)
	{
		c0 = (c0 + lsa[i]) % 255;
		c1 = (c1 + c0) % 255;
	}
	if(c0 != 0 || c1 != 0)
		return OspfErrorCode::ERR_LSA_CHECKSUM;
	if(lsa_header.ls_age > LSA_MAX_AGE) 
		return OspfErrorCode::ERR_LS_AGE;
	if(lsa_header.ls_sequence_number == RESERVED_LS_SEQ) 
		return OspfErrorCode::ERR_LS_SEQ;
	if(lsa_header.ls_type != 0x2001) 
		return OspfErrorCode::ERR_LSA_NOT_ROUTER;
	if(lsa_header.length < 24) 
		return OspfErrorCode::ERR_ROUTER_LSA_LENGTH;
	if((lsa_header.length -24) % 16 != 0) 
		return OspfErrorCode::ERR_ROUTER_LSA_LENGTH;
	int lsa_entry_num = (lsa_header.length - 24) / 16;
	
	std::vector<RouterLsaEntry> entries;
	for(int i = 0; i < lsa_entry_num; ++i)
	{
		uint8_t lsa_type = lsa[24 + 16 * i];
		if(!(lsa_type <= 4 && lsa_type >= 1)) 
			return OspfErrorCode::ERR_ROUTER_LSA_ENTRY_TYPE;
	}
	for(int i = 0; i < lsa_entry_num; ++i)
	{
		if(lsa[25 + 16 * i] != 0) 
			return OspfErrorCode::ERR_BAD_ZERO;
		RouterLsaEntry new_entry {};
		new_entry.type = lsa[24 + 16 * i];;
		new_entry.metric = (uint16_t)lsa[26 + 16 * i] << 8 | lsa[27 + 16 * i];
		for(int j = 0; j < 4; ++j)
		{
			new_entry.interface_id <<= 8;
			new_entry.interface_id += lsa[28 + 16 * i + j];
		}
		for(int j = 0; j < 4; ++j)
		{
			new_entry.neighbor_interface_id <<= 8;
			new_entry.neighbor_interface_id += lsa[32 + 16 * i + j];
		}
		for(int j = 0; j < 4; ++j)
		{
			new_entry.neighbor_router_id <<= 8;
			new_entry.neighbor_router_id += lsa[36 + 16 * i + j];
		}
		entries.push_back(new_entry);
	}
	RouterLsa need_to_output {};
	need_to_output.ls_age = lsa_header.ls_age;
	need_to_output.link_state_id = lsa_header.link_state_id;
	need_to_output.advertising_router = lsa_header.advertising_router;
	need_to_output.ls_sequence_number = lsa_header.ls_sequence_number;
	need_to_output.flags = lsa[20];
	need_to_output.zero = lsa[21];
	need_to_output.options = (uint16_t)lsa[22] << 8 | lsa[23];
	need_to_output.entries = entries;
	*output = need_to_output;
	return OspfErrorCode::SUCCESS;
}