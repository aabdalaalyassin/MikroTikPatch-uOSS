package patch

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

var netinstallBootArchitectures = map[uint16]string{
	129: "ppc",
	130: "ppc",
	131: "mipsbe",
	135: "ppc",
	136: "tile",
	137: "arm",
	138: "mmips",
	139: "arm64",
	143: "x86",
}

var netinstallBootResourceOrder = []uint16{129, 130, 131, 135, 136, 137, 138, 139, 143}

type peResourceSection struct {
	virtualAddress uint32
	rawSize        uint32
	rawOffset      uint32
}

type netinstallPE struct {
	data         []byte
	resourceRVA  uint32
	resourceSize uint32
	sections     []peResourceSection
}

type peResourceDirectoryEntry struct {
	name   uint32
	offset uint32
}

// PatchNetinstallPE patches every known RouterOS bootloader resource in the
// official Windows Netinstall executable. It refuses to return a partially
// patched executable.
func PatchNetinstallPE(data []byte, keys []KeyPair) ([]byte, error) {
	if len(keys) == 0 {
		return nil, errors.New("patch: no keys supplied for Netinstall")
	}
	for _, key := range keys {
		if len(key.Old) != 32 || len(key.New) != 32 {
			return nil, errors.New("patch: Netinstall public keys must be 32 bytes")
		}
		if bytes.Equal(key.Old, key.New) {
			return nil, errors.New("patch: Netinstall old and new public keys are identical")
		}
	}

	pe, err := parseNetinstallPE(data)
	if err != nil {
		return nil, err
	}
	root, err := pe.directoryEntries(0)
	if err != nil {
		return nil, err
	}

	var rcdata *peResourceDirectoryEntry
	for i := range root {
		if root[i].name&0x80000000 == 0 && root[i].name == 10 {
			if rcdata != nil {
				return nil, errors.New("patch: Netinstall PE has multiple RT_RCDATA resource directories")
			}
			rcdata = &root[i]
		}
	}
	if rcdata == nil || rcdata.offset&0x80000000 == 0 {
		return nil, errors.New("patch: Netinstall PE has no RT_RCDATA resource directory")
	}
	resources, err := pe.directoryEntries(rcdata.offset & 0x7fffffff)
	if err != nil {
		return nil, err
	}

	resourceByID := make(map[uint16]peResourceDirectoryEntry, len(netinstallBootArchitectures))
	for _, resource := range resources {
		if resource.name&0x80000000 != 0 {
			return nil, errors.New("patch: named Netinstall RT_RCDATA resources are unsupported")
		}
		if resource.name > 0xffff {
			return nil, fmt.Errorf("patch: invalid Netinstall RT_RCDATA resource ID %#x", resource.name)
		}
		id := uint16(resource.name)
		_, known := netinstallBootArchitectures[id]
		if !known {
			return nil, fmt.Errorf("patch: unknown Netinstall RT_RCDATA resource ID %d; refusing an incomplete patch", id)
		}
		if _, duplicate := resourceByID[id]; duplicate {
			return nil, fmt.Errorf("patch: duplicate Netinstall bootloader resource ID %d", id)
		}
		if resource.offset&0x80000000 == 0 {
			return nil, fmt.Errorf("patch: Netinstall resource %d is not a directory", id)
		}
		resourceByID[id] = resource
	}
	for _, id := range netinstallBootResourceOrder {
		if _, ok := resourceByID[id]; !ok {
			return nil, fmt.Errorf("patch: Netinstall is missing expected bootloader resource %d (%s)", id, netinstallBootArchitectures[id])
		}
	}

	patchedData := append([]byte(nil), data...)
	for _, id := range netinstallBootResourceOrder {
		resource := resourceByID[id]
		arch := netinstallBootArchitectures[id]
		leaves, err := pe.resourceLeaves(resource.offset&0x7fffffff, 0)
		if err != nil {
			return nil, fmt.Errorf("patch: Netinstall resource %d: %w", id, err)
		}
		if len(leaves) == 0 {
			return nil, fmt.Errorf("patch: Netinstall resource %d has no language data", id)
		}
		for _, leaf := range leaves {
			Logf("patching Netinstall resource %d (%s)\n", id, arch)
			resourceData, fileOffset, err := pe.resourceData(leaf)
			if err != nil {
				return nil, fmt.Errorf("patch: Netinstall resource %d: %w", id, err)
			}
			if len(resourceData) < 4 {
				return nil, fmt.Errorf("patch: Netinstall resource %d data is shorter than its length header", id)
			}
			payloadLength := uint64(binary.LittleEndian.Uint32(resourceData))
			if payloadLength == 0 || payloadLength > uint64(len(resourceData)-4) {
				return nil, fmt.Errorf("patch: Netinstall resource %d has invalid payload length %d", id, payloadLength)
			}
			payload := resourceData[4 : 4+int(payloadLength)]
			patched, matched, err := patchNetinstallBootloader(payload, keys, arch, id)
			if err != nil {
				return nil, fmt.Errorf("patch: Netinstall resource %d (%s): %w", id, arch, err)
			}
			if !matched {
				if id == 136 {
					Logf("Netinstall resource %d (%s) contains no stock key; leaving it unchanged\n", id, arch)
					continue
				}
				return nil, fmt.Errorf("patch: Netinstall resource %d (%s) did not contain the stock key", id, arch)
			}
			if len(patched) > len(resourceData)-4 {
				return nil, fmt.Errorf("patch: Netinstall resource %d (%s) grew beyond its resource slot", id, arch)
			}
			_, stillMatches, err := patchNetinstallBootloader(patched, keys, arch, id)
			if err != nil {
				return nil, fmt.Errorf("patch: verify Netinstall resource %d (%s): %w", id, arch, err)
			}
			if stillMatches {
				return nil, fmt.Errorf("patch: stock key remains in Netinstall resource %d (%s)", id, arch)
			}

			updated := make([]byte, len(resourceData))
			binary.LittleEndian.PutUint32(updated, uint32(len(patched)))
			copy(updated[4:], patched)
			copy(patchedData[fileOffset:fileOffset+len(resourceData)], updated)
		}
	}
	return patchedData, nil
}

func patchNetinstallBootloader(data []byte, keys []KeyPair, arch string, resourceID uint16) ([]byte, bool, error) {
	if resourceID == 143 && len(data) >= 2 && data[0] == 'M' && data[1] == 'Z' {
		return patchPEWithMatch(data, keys, arch)
	}
	return patchKernelWithMatch(data, keys, arch)
}

func parseNetinstallPE(data []byte) (*netinstallPE, error) {
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return nil, errors.New("patch: Netinstall input is not a PE executable")
	}
	peOffset := uint64(binary.LittleEndian.Uint32(data[0x3c:]))
	if peOffset+24 > uint64(len(data)) || string(data[peOffset:peOffset+4]) != "PE\x00\x00" {
		return nil, errors.New("patch: invalid Netinstall PE header")
	}
	sectionCount := uint64(binary.LittleEndian.Uint16(data[peOffset+6:]))
	optionalHeaderSize := uint64(binary.LittleEndian.Uint16(data[peOffset+20:]))
	optionalOffset := peOffset + 24
	optionalEnd := optionalOffset + optionalHeaderSize
	if optionalEnd > uint64(len(data)) || sectionCount == 0 {
		return nil, errors.New("patch: truncated Netinstall PE headers")
	}
	if optionalHeaderSize < 2 {
		return nil, errors.New("patch: missing Netinstall PE optional header")
	}

	var directoryOffset, directoryCountOffset uint64
	switch binary.LittleEndian.Uint16(data[optionalOffset:]) {
	case 0x10b:
		directoryOffset, directoryCountOffset = 96, 92
	case 0x20b:
		directoryOffset, directoryCountOffset = 112, 108
	default:
		return nil, errors.New("patch: unsupported Netinstall PE optional header")
	}
	if optionalHeaderSize < directoryOffset+3*8 || optionalHeaderSize < directoryCountOffset+4 {
		return nil, errors.New("patch: truncated Netinstall PE data directories")
	}
	if binary.LittleEndian.Uint32(data[optionalOffset+directoryCountOffset:]) <= 2 {
		return nil, errors.New("patch: Netinstall PE has no resource data directory")
	}
	resourceRVA := binary.LittleEndian.Uint32(data[optionalOffset+directoryOffset+2*8:])
	resourceSize := binary.LittleEndian.Uint32(data[optionalOffset+directoryOffset+2*8+4:])
	if resourceRVA == 0 || resourceSize < 16 {
		return nil, errors.New("patch: invalid Netinstall PE resource directory")
	}

	sectionTable := optionalEnd
	if sectionTable+sectionCount*40 > uint64(len(data)) {
		return nil, errors.New("patch: truncated Netinstall PE section table")
	}
	sections := make([]peResourceSection, 0, sectionCount)
	for i := uint64(0); i < sectionCount; i++ {
		entry := sectionTable + i*40
		sections = append(sections, peResourceSection{
			virtualAddress: binary.LittleEndian.Uint32(data[entry+12:]),
			rawSize:        binary.LittleEndian.Uint32(data[entry+16:]),
			rawOffset:      binary.LittleEndian.Uint32(data[entry+20:]),
		})
	}

	pe := &netinstallPE{
		data:         data,
		resourceRVA:  resourceRVA,
		resourceSize: resourceSize,
		sections:     sections,
	}
	if _, err := pe.rvaOffset(resourceRVA, 16); err != nil {
		return nil, fmt.Errorf("patch: invalid Netinstall PE resource directory: %w", err)
	}
	return pe, nil
}

func (pe *netinstallPE) rvaOffset(rva, size uint32) (int, error) {
	start := uint64(rva)
	end := start + uint64(size)
	if end < start {
		return 0, errors.New("RVA range overflow")
	}
	for _, section := range pe.sections {
		sectionStart := uint64(section.virtualAddress)
		sectionEnd := sectionStart + uint64(section.rawSize)
		if start < sectionStart || end > sectionEnd {
			continue
		}
		fileOffset := uint64(section.rawOffset) + start - sectionStart
		if fileOffset+uint64(size) > uint64(len(pe.data)) {
			return 0, errors.New("RVA maps outside the PE file")
		}
		return int(fileOffset), nil
	}
	return 0, errors.New("RVA is not backed by PE section data")
}

func (pe *netinstallPE) resourceRange(relative, size uint32) ([]byte, error) {
	end := uint64(relative) + uint64(size)
	if end < uint64(relative) || end > uint64(pe.resourceSize) {
		return nil, errors.New("resource directory offset is out of bounds")
	}
	rva := uint64(pe.resourceRVA) + uint64(relative)
	if rva > 0xffffffff {
		return nil, errors.New("resource directory RVA overflow")
	}
	offset, err := pe.rvaOffset(uint32(rva), size)
	if err != nil {
		return nil, err
	}
	return pe.data[offset : offset+int(size)], nil
}

func (pe *netinstallPE) directoryEntries(relative uint32) ([]peResourceDirectoryEntry, error) {
	header, err := pe.resourceRange(relative, 16)
	if err != nil {
		return nil, err
	}
	named := uint32(binary.LittleEndian.Uint16(header[12:]))
	ids := uint32(binary.LittleEndian.Uint16(header[14:]))
	count := named + ids
	entriesOffset := uint64(relative) + 16
	entriesSize := uint64(count) * 8
	if entriesOffset+entriesSize > 0xffffffff {
		return nil, errors.New("resource directory entry count overflow")
	}
	entries, err := pe.resourceRange(uint32(entriesOffset), uint32(entriesSize))
	if err != nil {
		return nil, err
	}
	out := make([]peResourceDirectoryEntry, 0, count)
	for i := uint32(0); i < count; i++ {
		out = append(out, peResourceDirectoryEntry{
			name:   binary.LittleEndian.Uint32(entries[i*8:]),
			offset: binary.LittleEndian.Uint32(entries[i*8+4:]),
		})
	}
	return out, nil
}

func (pe *netinstallPE) resourceLeaves(relative uint32, depth int) ([]uint32, error) {
	if depth > 4 {
		return nil, errors.New("resource tree is too deep")
	}
	entries, err := pe.directoryEntries(relative)
	if err != nil {
		return nil, err
	}
	var leaves []uint32
	for _, entry := range entries {
		if entry.name&0x80000000 != 0 {
			return nil, errors.New("named language resources are unsupported")
		}
		if entry.offset&0x80000000 != 0 {
			children, err := pe.resourceLeaves(entry.offset&0x7fffffff, depth+1)
			if err != nil {
				return nil, err
			}
			leaves = append(leaves, children...)
			continue
		}
		leaves = append(leaves, entry.offset)
	}
	return leaves, nil
}

func (pe *netinstallPE) resourceData(relative uint32) ([]byte, int, error) {
	entry, err := pe.resourceRange(relative, 16)
	if err != nil {
		return nil, 0, err
	}
	rva := binary.LittleEndian.Uint32(entry)
	size := binary.LittleEndian.Uint32(entry[4:])
	if size == 0 {
		return nil, 0, errors.New("resource data is empty")
	}
	offset, err := pe.rvaOffset(rva, size)
	if err != nil {
		return nil, 0, err
	}
	return pe.data[offset : offset+int(size)], offset, nil
}
