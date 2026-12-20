#include <stdio.h>
#include <string.h>
#include <fstream>
#include <sstream>
#include "../jni/ac/ac_crypto.h"
using namespace accr;
static std::vector<uint8_t> hx(const std::string& s) { std::vector<uint8_t> v(s.size() / 2); if (!s.empty()) hexdec(s.c_str(), v.data(), v.size()); return v; }
int main(int argc, char** argv) {
  std::ifstream f(argc > 1 ? argv[1] : "tests/vectors.txt");
  std::string line; int ok = 0, bad = 0;
  while (std::getline(f, line)) {
    std::istringstream is(line); std::string kind; is >> kind;
    if (kind == "sha256" || kind == "sha512") {
      std::string m, d; std::getline(is, m, ' '); is >> m >> d; // handles empty msg
      // re-parse robustly
      std::istringstream is2(line); std::string k2, mm, dd; is2 >> k2; std::vector<std::string> parts; std::string t; while (is2 >> t) parts.push_back(t);
      mm = parts.size() == 2 ? parts[0] : ""; dd = parts.back();
      auto msg = hx(mm); uint8_t out[64];
      size_t dl = kind == "sha256" ? 32 : 64;
      if (kind == "sha256") sha256(msg.data(), msg.size(), out); else sha512(msg.data(), msg.size(), out);
      bool r = hexenc(out, dl) == dd; r ? ok++ : bad++; if (!r) printf("FAIL %s len=%zu\n", kind.c_str(), msg.size());
    } else if (kind == "ed") {
      std::vector<std::string> parts; std::string t; while (is >> t) parts.push_back(t);
      std::string pk = parts[0], m = parts.size() == 4 ? parts[1] : "", sg = parts[parts.size() - 2]; int want = atoi(parts.back().c_str());
      auto P = hx(pk), M = hx(m), S = hx(sg);
      bool r = ed25519_verify(S.data(), M.data(), M.size(), P.data()) == (want == 1); r ? ok++ : bad++; if (!r) printf("FAIL ed want=%d\n", want);
    }
  }
  std::vector<uint8_t> b; b64dec("aGVsbG8gd29ybGQ=", b); bool r = std::string(b.begin(), b.end()) == "hello world"; r ? ok++ : bad++;
  printf("crypto vectors: ok=%d bad=%d\n", ok, bad);
  return bad != 0;
}
