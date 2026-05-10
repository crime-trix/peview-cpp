#include <peview/peview.hpp>

#include <fstream>
#include <iostream>
#include <iterator>
#include <vector>

int main(int argc, char** argv)
{
    if (argc != 2) {
        std::cerr << "usage: peview-dump <pe-file>\n";
        return 1;
    }

    std::ifstream file(argv[1], std::ios::binary);
    if (!file) {
        std::cerr << "failed to open input\n";
        return 1;
    }

    std::vector<char> raw((std::istreambuf_iterator<char>(file)), {});
    std::span bytes(reinterpret_cast<const std::byte*>(raw.data()), raw.size());

    peview::image image(bytes);
    if (const auto parsed = image.parse(); !parsed) {
        std::cerr << peview::to_string(parsed.error()) << '\n';
        return 1;
    }

    std::cout << (image.is_64() ? "PE64" : "PE32") << "\nsections:\n";
    for (const auto& section : image.sections()) {
        std::cout << "  " << section.name << " rva=0x" << std::hex << section.rva
                  << " raw=0x" << section.raw_offset << std::dec << '\n';
    }

    if (const auto exports = image.exports()) {
        std::cout << "exports: " << exports->size() << '\n';
    }

    if (const auto imports = image.imports()) {
        std::cout << "imports: " << imports->size() << '\n';
    }

    if (const auto tls = image.tls()) {
        std::cout << "tls callbacks: " << tls->callback_rvas.size() << '\n';
        for (const auto rva : tls->callback_rvas) {
            std::cout << "  callback rva=0x" << std::hex << rva << std::dec << '\n';
        }
    }
}
