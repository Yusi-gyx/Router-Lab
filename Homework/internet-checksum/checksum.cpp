#include "checksum.h"
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

bool validateAndFillChecksum(uint8_t *packet, size_t len)
{
  // TODO
  struct ip6_hdr *ip6 = (struct ip6_hdr *)packet;
  // check next header
  uint8_t nxt_header = ip6->ip6_nxt;
  if (nxt_header == IPPROTO_UDP)
  {
    // UDP
    struct udphdr *udp = (struct udphdr *)&packet[sizeof(struct ip6_hdr)];
    // length: udp->uh_ulen
    // checksum: udp->uh_sum
    uint32_t sum = 0;
    size_t udp_len = ntohs(udp->uh_ulen);
    size_t times = udp_len / 2;
    uint8_t pseudo_header[40] = {};
    memcpy(pseudo_header, ip6->ip6_src.s6_addr, 16);
    memcpy(pseudo_header + 16, ip6->ip6_dst.s6_addr, 16);
    uint32_t length_be = htonl(static_cast<uint32_t>(udp_len));
    memcpy(pseudo_header + 32, &length_be, sizeof(length_be));
    pseudo_header[39] = ip6->ip6_nxt;
    for(int i = 0; i < 20; ++i)
    {
      sum = sum + ((uint16_t)pseudo_header[2 * i] << 8 | pseudo_header[2 * i + 1]);
      while(sum >> 16)
      {
        sum = (sum & 0xFFFF) + (sum >> 16);
      }
    }
    const uint32_t pseudo_sum = sum;      //伪头部的校验和不需要重新计算
    for (int i = 0; i < times; ++i)
    {
      sum = sum + ((uint16_t)packet[sizeof(struct ip6_hdr) + 2 * i] << 8 | packet[sizeof(struct ip6_hdr) + 2 * i + 1]);
      while (sum >> 16) // 发生了溢出
      {
        sum = (sum & 0xFFFF) + (sum >> 16);
      }
    }
    if (udp_len % 2) // udp载荷长度为奇数，处理最后一个字节
    {
      sum = sum + ((uint16_t)packet[sizeof(struct ip6_hdr) + 2 * times] << 8);
      while (sum >> 16)
      {
        sum = (sum & 0xFFFF) + (sum >> 16);
      }
    }
    if(udp->uh_sum != 0 && sum == 0xFFFF) return true;
    udp->uh_sum = 0;
    sum = pseudo_sum;
    //重新计算checksum
    for (int i = 0; i < times; ++i)
    {
      sum = sum + ((uint16_t)packet[sizeof(struct ip6_hdr) + 2 * i] << 8 | packet[sizeof(struct ip6_hdr) + 2 * i + 1]);
      while (sum >> 16) // 发生了溢出
      {
        sum = (sum & 0xFFFF) + (sum >> 16);
      }
    }
    if (udp_len % 2) // udp载荷长度为奇数，处理最后一个字节
    {
      sum = sum + ((uint16_t)packet[sizeof(struct ip6_hdr) + 2 * times] << 8);
      while (sum >> 16)
      {
        sum = (sum & 0xFFFF) + (sum >> 16);
      }
    }
    uint16_t new_checksum = static_cast<uint16_t>(~sum);
    if(new_checksum == 0)
      new_checksum = 0xFFFF;
    udp->uh_sum = htons(new_checksum);
  }
  else if (nxt_header == IPPROTO_ICMPV6)
  {
    // ICMPv6
    struct icmp6_hdr *icmp =
        (struct icmp6_hdr *)&packet[sizeof(struct ip6_hdr)];
    // length: len-sizeof(struct ip6_hdr)
    // checksum: icmp->icmp6_cksum
    uint32_t sum = 0;
    size_t icmp_len = len - sizeof(struct ip6_hdr);
    size_t times = icmp_len / 2;
    uint8_t pseudo_header[40] = {};
    memcpy(pseudo_header, ip6->ip6_src.s6_addr, 16);
    memcpy(pseudo_header + 16, ip6->ip6_dst.s6_addr, 16);
    uint32_t length_be = htonl(static_cast<uint32_t>(icmp_len));
    memcpy(pseudo_header + 32, &length_be, sizeof(length_be));
    pseudo_header[39] = ip6->ip6_nxt;
    for(int i = 0; i < 20; ++i)
    {
      sum = sum + ((uint16_t)pseudo_header[2 * i] << 8 | pseudo_header[2 * i + 1]);
      while(sum >> 16)
      {
        sum = (sum & 0xFFFF) + (sum >> 16);
      }
    }
    const uint32_t pseudo_sum = sum;
    for (int i = 0; i < times; ++i)
    {
      sum = sum + ((uint16_t)packet[sizeof(struct ip6_hdr) + 2 * i] << 8 | packet[sizeof(struct ip6_hdr) + 2 * i + 1]);
      while (sum >> 16) // 发生了溢出
      {
        sum = (sum & 0xFFFF) + (sum >> 16);
      }
    }
    if (icmp_len % 2) // udp载荷长度为奇数，处理最后一个字节
    {
      sum = sum + ((uint16_t)packet[sizeof(struct ip6_hdr) + 2 * times] << 8);
      while (sum >> 16)
      {
        sum = (sum & 0xFFFF) + (sum >> 16);
      }
    }
    const bool valid = (sum == 0xFFFF);
    icmp->icmp6_cksum = 0;
    sum = pseudo_sum;
    //重新计算checksum
    for (int i = 0; i < times; ++i)
    {
      sum = sum + ((uint16_t)packet[sizeof(struct ip6_hdr) + 2 * i] << 8 | packet[sizeof(struct ip6_hdr) + 2 * i + 1]);
      while (sum >> 16) // 发生了溢出
      {
        sum = (sum & 0xFFFF) + (sum >> 16);
      }
    }
    if (icmp_len % 2) // udp载荷长度为奇数，处理最后一个字节
    {
      sum = sum + ((uint16_t)packet[sizeof(struct ip6_hdr) + 2 * times] << 8);
      while (sum >> 16)
      {
        sum = (sum & 0xFFFF) + (sum >> 16);
      }
    }
    uint16_t new_checksum = static_cast<uint16_t>(~sum);
    icmp->icmp6_cksum = htons(new_checksum);
    return valid;
  }
  else
  {
    assert(false);
  }
  return false;
}
