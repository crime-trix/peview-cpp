# peview-cpp

`peview-cpp` is a small C++20 PE parser for tools that need to inspect Windows binaries without pulling in a large framework.

[![ci](https://github.com/crime-trix/peview-cpp/actions/workflows/ci.yml/badge.svg)](https://github.com/crime-trix/peview-cpp/actions/workflows/ci.yml)

It reads sections, exports, forwarded exports, imports, and TLS callback metadata from a byte span. The parser is deliberately boring: every RVA translation and table walk goes through bounds checks.

```cpp
std::vector<char> raw = read_file("ntdll.dll");
peview::image image(std::as_bytes(std::span(raw)));

if (auto ok = image.parse()) {
    for (const auto& section : image.sections()) {
        std::cout << section.name << "\n";
    }
}
```

## Build

```sh
cmake -S . -B build -DPEVIEW_BUILD_EXAMPLES=ON
cmake --build build --config Release
```
