// ac_json.h - tiny reader for our own signed payloads: flat objects, string arrays, ints. no escapes beyond \" \\ \/
#pragma once
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <string>
#include <vector>

namespace acj {

static inline void skip_ws(const std::string& s, size_t& i) {
  while (i < s.size() && (s[i] == ' ' || s[i] == '\n' || s[i] == '\r' || s[i] == '\t')) i++;
}

// finds "key" : and leaves pos on the value
static inline bool find_value(const std::string& js, const char* key, size_t& pos) {
  std::string pat = std::string("\"") + key + "\"";
  size_t from = 0;
  for (;;) {
    size_t k = js.find(pat, from);
    if (k == std::string::npos) return false;
    size_t i = k + pat.size();
    skip_ws(js, i);
    if (i < js.size() && js[i] == ':') {
      i++;
      skip_ws(js, i);
      pos = i;
      return true;
    }
    from = k + 1;
  }
}

static inline bool read_str(const std::string& js, size_t& i, std::string& out) {
  if (i >= js.size() || js[i] != '"') return false;
  i++;
  out.clear();
  while (i < js.size() && js[i] != '"') {
    if (js[i] == '\\' && i + 1 < js.size()) {
      i++;
      out += js[i++];
    } else {
      out += js[i++];
    }
  }
  if (i >= js.size()) return false;
  i++;
  return true;
}

static inline bool get_str(const std::string& js, const char* key, std::string& out) {
  size_t p;
  return find_value(js, key, p) && read_str(js, p, out);
}

static inline bool get_int(const std::string& js, const char* key, int64_t& out) {
  size_t p;
  if (!find_value(js, key, p)) return false;
  char* end = nullptr;
  long long v = strtoll(js.c_str() + p, &end, 10);
  if (end == js.c_str() + p) return false;
  out = v;
  return true;
}

static inline bool get_arr(const std::string& js, const char* key, std::vector<std::string>& out) {
  size_t p;
  out.clear();
  if (!find_value(js, key, p) || p >= js.size() || js[p] != '[') return false;
  p++;
  for (;;) {
    skip_ws(js, p);
    if (p >= js.size()) return false;
    if (js[p] == ']') return true;
    std::string v;
    if (!read_str(js, p, v)) return false;
    out.push_back(v);
    skip_ws(js, p);
    if (p < js.size() && js[p] == ',') p++;
  }
}

}  // namespace acj
