// FileCarverModule/SignatureScanner.cpp
#include "FileCarver.hpp"

std::vector<FileSignature> SignatureScanner::getDefaultSignatures() {
    return {
        // Standard Multimedia & Documents
        {"jpg",  "image/jpeg",                   {0xFF, 0xD8, 0xFF},                         {0xFF, 0xD9},                         15728640,  CarveStrategy::BIFRAGMENT_GAP},
        {"png",  "image/png",                    {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}, {0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82}, 10485760, CarveStrategy::CONTIGUOUS},
        {"pdf",  "application/pdf",              {0x25, 0x50, 0x44, 0x46},                   {0x25, 0x25, 0x45, 0x4F, 0x46},       31457280,  CarveStrategy::BIFRAGMENT_GAP},
        {"zip",  "application/zip",              {0x50, 0x4B, 0x03, 0x04},                   {0x50, 0x4B, 0x05, 0x06},             52428800,  CarveStrategy::BIFRAGMENT_GAP},
        {"mp4",  "video/mp4",                    {0x00, 0x00, 0x00, 0x20, 0x66, 0x74, 0x79, 0x70}, {},                             104857600, CarveStrategy::CONTIGUOUS},

        // Forensic & System Artifacts
        {"sqlite", "application/x-sqlite3",      {0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6F, 0x72, 0x6D, 0x61, 0x74, 0x20, 0x33, 0x00}, {}, 67108864, CarveStrategy::CONTIGUOUS},
        {"evtx",   "application/x-ms-eventlog",  {0x45, 0x6C, 0x66, 0x46, 0x69, 0x6C, 0x65, 0x00}, {},                             33554432,  CarveStrategy::CONTIGUOUS},
        {"regf",   "application/x-registry-hive",{0x72, 0x65, 0x67, 0x66},                   {},                                   67108864,  CarveStrategy::CONTIGUOUS},
        {"pcap",   "application/vnd.tcpdump.pcap",{0xD4, 0xC3, 0xB2, 0xA1},                  {},                                   52428800,  CarveStrategy::CONTIGUOUS},
        {"pcapng", "application/x-pcapng",       {0x0A, 0x0D, 0x0D, 0x0A},                  {},                                   52428800,  CarveStrategy::CONTIGUOUS}
    };
}