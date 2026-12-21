// ItlPnvm.hpp: the PNVM file belonging to each firmware. Arguments: the driver's source and its firmware directory.
#include <ItlPnvm.hpp>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <set>
#include <string>

int main(int argc, char **argv)
{
    assert(argc == 3);
    char name[64];
    // The last character before the API number used to be cut off too ("iwlwifi-so-a0-gf-a.pnvm"), so no PNVM was
    // ever found.
    assert(ItlPnvm::fileName("iwlwifi-so-a0-gf-a0-68.ucode", name, sizeof(name)));
    assert(!std::strcmp(name, "iwlwifi-so-a0-gf-a0.pnvm"));
    assert(!ItlPnvm::fileName("iwlwifi", name, sizeof(name)) && !name[0]);
    assert(!ItlPnvm::fileName("-68.ucode", name, sizeof(name)));
    assert(!ItlPnvm::fileName("", name, sizeof(name)));
    assert(!ItlPnvm::fileName(nullptr, name, sizeof(name)));
    char exact[6 + 1], small[6];
    assert(ItlPnvm::fileName("a-1", exact, sizeof(exact)) && !std::strcmp(exact, "a.pnvm"));
    assert(!ItlPnvm::fileName("a-1", small, sizeof(small)) && !small[0]);

    // Every bundled firmware for a "gf" radio has its PNVM bundled under the name the driver looks for.
    std::ifstream source(argv[1]);
    assert(source);
    std::set<std::string> found;
    const std::string key = ".fwname = \"";
    for (std::string line; std::getline(source, line);) {
        const size_t at = line.find(key);
        if (at == std::string::npos)
            continue;
        const size_t from = at + key.size();
        const std::string firmware = line.substr(from, line.find('"', from) - from);
        if (firmware.find("-gf") == std::string::npos ||
            !std::ifstream(std::string(argv[2]) + "/" + firmware))
            continue;
        assert(ItlPnvm::fileName(firmware.c_str(), name, sizeof(name)));
        assert(std::ifstream(std::string(argv[2]) + "/" + name));
        found.insert(name);
    }
    assert(found.size() == 3);
    std::printf("pnvm_name: ok\n");
    return 0;
}
