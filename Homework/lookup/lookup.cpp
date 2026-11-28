#include "lookup.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <vector>

//全局的路由表
std::vector<RoutingTableEntry> rt;
void update(bool insert, const RoutingTableEntry entry)
{
  // TODO
  int searched = -1;      //首先搜索路由表中是否已有对应的表项
  for(int i = 0; i < rt.size(); ++i) 
  {
    if(rt[i].addr == entry.addr && rt[i].len == entry.len)
    {
      searched = i;
      break;
    }
  }
  if(insert)
  {
    if(searched == -1) 
      rt.push_back(entry);
    else 
      rt[searched] = entry;
  }
  else
  {
    if(searched != -1) rt.erase(rt.begin() + searched);
  }
}

bool prefix_query(const in6_addr addr, in6_addr *nexthop, uint32_t *if_index)
{
  // TODO
  int len = rt.size();
  int longest_matched = -1;
  for(int i = 0; i < len; ++i) 
  {
    if((addr & len_to_mask(rt[i].len)) == rt[i].addr) 
    {
      if(longest_matched == -1) 
      {
        longest_matched = i;
        continue;
      }
      if(rt[i].len > rt[longest_matched].len)
        longest_matched = i;
    }
  }
  if(longest_matched == -1)
    return false;
  *nexthop = rt[longest_matched].nexthop;
  *if_index = rt[longest_matched].if_index;
  return true;
}

int mask_to_len(const in6_addr mask)
{
  // TODO
  int i = 15;
  int cnt = 0;
  bool flag = false;
  for (int i = 0; i < 16; ++i)
  {
    unsigned int t = mask.s6_addr[i];
    unsigned int s = 128;
    for (int j = 0; j < 8; ++j)
    {
      if (t & s)
        cnt++;
      else
      {
        flag = true;
        break;
      }
      s >>= 1;
    }
    if (flag)
      break;
  }
  return cnt;
}

in6_addr len_to_mask(int len)
{
  // TODO
  in6_addr res;
  int full = len / 8;   // 计算有几个全1的字节
  int rem = len % 8; // 剩余的1的个数
  for (int i = 0; i < full; ++i)
  {
    res.s6_addr[i] = 0xFF;
  }
  int mid = 0;
  int s = 128;
  while (rem > 0)
  {
    mid += s;
    s >>= 1;
    rem--;
  }
  res.s6_addr[full] = mid;
  for (int i = full + 1; i < 16; ++i)
    res.s6_addr[i] = 0x00;
  return res;
}
