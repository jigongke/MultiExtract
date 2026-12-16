# Components in this Windows release

- Qt Base and Qt Image Formats 6.8.3, dynamically linked. Copyright The Qt Company Ltd. and contributors. LGPL v3. The portable directory distribution allows replacing Qt DLLs. Source packages are available at https://download.qt.io/archive/qt/6.8/6.8.3/submodules/ and the Qt attributions are in the source trees.
- MinGW-w64 13.1.0 toolchain runtime, libstdc++, libgcc and winpthreads. See the bundled license texts and GCC Runtime Library Exception.
- zlib, libzstd, and Bouncy Castle Cryptography. See the bundled license texts.
- The original MultiExtract S.S.E. helper is compiled alongside this release. The executable does not bundle Java, PeaZip, WinRAR, Bandizip or 7-Zip.


- MultiExtractSse.dll incorporates the BLAKE3 1.8.2 C implementation and Windows x64 assembly (Apache-2.0, BLAKE3-LICENSE.txt), and the Blowfish block encryption primitive and key schedule adapted from OpenSSL 3.5.4 (Apache-2.0, OpenSSL-LICENSE.txt). Modifications are indicated in blowfish.inc. See vendor.py for upstream URLs and archive hashes.
