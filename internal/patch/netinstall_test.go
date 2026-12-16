package patch

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"mikrotikpatch/internal/lzma"
)

func TestPatchNetinstallPEAllBootloaderResources(t *testing.T) {
	oldKey := make([]byte, 32)
	newKey := make([]byte, 32)
	for i := range oldKey {
		oldKey[i] = byte(i + 1)
		newKey[i] = byte(0x80 + i)
	}

	resources := make(map[uint16][]byte, len(netinstallBootArchitectures))
	for id := range netinstallBootArchitectures {
		resources[id] = testNetinstallELF(t, oldKey)
	}
	input := testNetinstallPE(t, resources)
	output, err := PatchNetinstallPE(input, []KeyPair{{Old: oldKey, New: newKey}})
	if err != nil {
		t.Fatalf("PatchNetinstallPE: %v", err)
	}
	if len(output) != len(input) {
		t.Fatalf("patched executable length = %d, want %d", len(output), len(input))
	}
	verifyNetinstallELFResources(t, output, oldKey, newKey)
}

func TestPatchNetinstallPERejectsMissingResource(t *testing.T) {
	oldKey := bytes.Repeat([]byte{0x11}, 32)
	resources := make(map[uint16][]byte, len(netinstallBootArchitectures)-1)
	for id := range netinstallBootArchitectures {
		if id != 143 {
			resources[id] = testNetinstallELF(t, oldKey)
		}
	}
	_, err := PatchNetinstallPE(testNetinstallPE(t, resources), []KeyPair{{
		Old: oldKey,
		New: bytes.Repeat([]byte{0x22}, 32),
	}})
	if err == nil || !strings.Contains(err.Error(), "missing expected bootloader resource 143") {
		t.Fatalf("PatchNetinstallPE error = %v, want missing resource error", err)
	}
}

func TestPatchNetinstallPERejectsUnknownResource(t *testing.T) {
	oldKey := bytes.Repeat([]byte{0x11}, 32)
	newKey := bytes.Repeat([]byte{0x22}, 32)
	resources := make(map[uint16][]byte, len(netinstallBootArchitectures)+1)
	for id := range netinstallBootArchitectures {
		resources[id] = testNetinstallELF(t, oldKey)
	}
	resources[150] = testNetinstallELF(t, oldKey)

	_, err := PatchNetinstallPE(testNetinstallPE(t, resources), []KeyPair{{Old: oldKey, New: newKey}})
	if err == nil || !strings.Contains(err.Error(), "unknown Netinstall RT_RCDATA resource ID 150") {
		t.Fatalf("PatchNetinstallPE error = %v, want unknown resource error", err)
	}
}

func TestPatchNetinstallPERejectsNamedLanguageResource(t *testing.T) {
	oldKey := bytes.Repeat([]byte{0x11}, 32)
	newKey := bytes.Repeat([]byte{0x22}, 32)
	resources := make(map[uint16][]byte, len(netinstallBootArchitectures))
	for id := range netinstallBootArchitectures {
		resources[id] = testNetinstallELF(t, oldKey)
	}
	input := testNetinstallPE(t, resources)
	// Resource 129 is first in the fixture's sorted table; mark its language
	// entry as named so the patcher cannot silently skip that payload.
	binary.LittleEndian.PutUint32(input[0x280:], 0x80000020)

	_, err := PatchNetinstallPE(input, []KeyPair{{Old: oldKey, New: newKey}})
	if err == nil || !strings.Contains(err.Error(), "named language resources are unsupported") {
		t.Fatalf("PatchNetinstallPE error = %v, want named-language error", err)
	}
}

func TestPatchNetinstallPERejectsInvalidResourceLength(t *testing.T) {
	oldKey := bytes.Repeat([]byte{0x11}, 32)
	newKey := bytes.Repeat([]byte{0x22}, 32)
	resources := make(map[uint16][]byte, len(netinstallBootArchitectures))
	for id := range netinstallBootArchitectures {
		resources[id] = testNetinstallELF(t, oldKey)
	}
	input := testNetinstallPE(t, resources)
	offset := netinstallResourceDataOffset(t, input, 129)
	binary.LittleEndian.PutUint32(input[offset:], ^uint32(0))

	_, err := PatchNetinstallPE(input, []KeyPair{{Old: oldKey, New: newKey}})
	if err == nil || !strings.Contains(err.Error(), "has invalid payload length") {
		t.Fatalf("PatchNetinstallPE error = %v, want invalid resource length error", err)
	}
}

func TestPatchNetinstallPERejectsUnpatchedResource(t *testing.T) {
	oldKey := bytes.Repeat([]byte{0x11}, 32)
	newKey := bytes.Repeat([]byte{0x22}, 32)
	resources := make(map[uint16][]byte, len(netinstallBootArchitectures))
	for id := range netinstallBootArchitectures {
		resources[id] = testNetinstallELF(t, oldKey)
	}
	resources[138] = testNetinstallELF(t, bytes.Repeat([]byte{0x33}, 32))
	_, err := PatchNetinstallPE(testNetinstallPE(t, resources), []KeyPair{{Old: oldKey, New: newKey}})
	if err == nil || !strings.Contains(err.Error(), "resource 138 (mmips) did not contain the stock key") {
		t.Fatalf("PatchNetinstallPE error = %v, want missing-key error", err)
	}
}

func TestPatchNetinstallPELeavesKeylessTileResourceUntouched(t *testing.T) {
	oldKey := bytes.Repeat([]byte{0x11}, 32)
	newKey := bytes.Repeat([]byte{0x22}, 32)
	resources := make(map[uint16][]byte, len(netinstallBootArchitectures))
	for id := range netinstallBootArchitectures {
		resources[id] = testNetinstallELF(t, oldKey)
	}
	resources[136] = testNetinstallELF(t, bytes.Repeat([]byte{0x33}, 32))

	input := testNetinstallPE(t, resources)
	output, err := PatchNetinstallPE(input, []KeyPair{{Old: oldKey, New: newKey}})
	if err != nil {
		t.Fatalf("PatchNetinstallPE: %v", err)
	}
	if got, want := netinstallResourcePayload(t, output, 136), netinstallResourcePayload(t, input, 136); !bytes.Equal(got, want) {
		t.Fatal("keyless Tile bootloader resource was changed")
	}
}

func testNetinstallELF(t *testing.T, key []byte) []byte {
	t.Helper()
	initrd := bytes.Repeat([]byte{0x5a}, 4096)
	copy(initrd[128:], key)
	compressed, err := lzma.Encode(initrd, lzma.Options{Preset: 1, Check: lzma.CheckCRC32})
	if err != nil {
		t.Fatalf("compress test initrd: %v", err)
	}
	return append([]byte{0x7f, 'E', 'L', 'F', 1, 1, 1, 0}, compressed...)
}

func testNetinstallPE(t *testing.T, resources map[uint16][]byte) []byte {
	t.Helper()
	const (
		peOffset        = 0x80
		optionalSize    = 224
		rawOffset       = 0x200
		resourceRVA     = 0x1000
		resourceTypeRVA = 0x18
	)
	ids := make([]int, 0, len(resources))
	for id := range resources {
		ids = append(ids, int(id))
	}
	for i := 0; i < len(ids); i++ {
		for j := i + 1; j < len(ids); j++ {
			if ids[j] < ids[i] {
				ids[i], ids[j] = ids[j], ids[i]
			}
		}
	}

	typeTableSize := uint32(16 + len(ids)*8)
	languageStart := uint32((int(resourceTypeRVA) + int(typeTableSize) + 3) &^ 3)
	dataStart := languageStart + uint32(len(ids))*24
	payloadStart := dataStart + uint32(len(ids))*16
	payloadOffsets := make(map[uint16]uint32, len(ids))
	dataOffsets := make(map[uint16]uint32, len(ids))
	cursor := payloadStart
	for _, id := range ids {
		payload := resources[uint16(id)]
		payloadOffsets[uint16(id)] = cursor
		dataOffsets[uint16(id)] = dataStart + uint32(len(dataOffsets))*16
		cursor += 4 + uint32(len(payload))
	}
	resourceSize := cursor
	rawSize := (resourceSize + 0x1ff) &^ 0x1ff
	sectionTable := uint64(peOffset + 24 + optionalSize)
	fileSize := rawOffset + int(rawSize)
	data := make([]byte, fileSize)

	copy(data, "MZ")
	binary.LittleEndian.PutUint32(data[0x3c:], peOffset)
	copy(data[peOffset:], "PE\x00\x00")
	coff := peOffset + 4
	binary.LittleEndian.PutUint16(data[coff+2:], 1)
	binary.LittleEndian.PutUint16(data[coff+16:], optionalSize)
	optional := coff + 20
	binary.LittleEndian.PutUint16(data[optional:], 0x10b)
	binary.LittleEndian.PutUint32(data[optional+92:], 16)
	binary.LittleEndian.PutUint32(data[optional+96+2*8:], resourceRVA)
	binary.LittleEndian.PutUint32(data[optional+96+2*8+4:], resourceSize)
	binary.LittleEndian.PutUint32(data[sectionTable+8:], resourceSize)
	binary.LittleEndian.PutUint32(data[sectionTable+12:], resourceRVA)
	binary.LittleEndian.PutUint32(data[sectionTable+16:], rawSize)
	binary.LittleEndian.PutUint32(data[sectionTable+20:], rawOffset)
	copy(data[sectionTable:], ".rsrc")

	rootFileOffset := rawOffset
	binary.LittleEndian.PutUint16(data[rootFileOffset+14:], 1)
	binary.LittleEndian.PutUint32(data[rootFileOffset+16:], 10)
	binary.LittleEndian.PutUint32(data[rootFileOffset+20:], 0x80000000|resourceTypeRVA)

	typeFileOffset := rawOffset + int(resourceTypeRVA)
	binary.LittleEndian.PutUint16(data[typeFileOffset+14:], uint16(len(ids)))
	for i, id := range ids {
		languageDir := languageStart + uint32(i)*24
		entry := typeFileOffset + 16 + i*8
		binary.LittleEndian.PutUint32(data[entry:], uint32(id))
		binary.LittleEndian.PutUint32(data[entry+4:], 0x80000000|languageDir)

		languageFileOffset := rawOffset + int(languageDir)
		binary.LittleEndian.PutUint16(data[languageFileOffset+14:], 1)
		binary.LittleEndian.PutUint32(data[languageFileOffset+16:], 0x409)
		binary.LittleEndian.PutUint32(data[languageFileOffset+20:], dataOffsets[uint16(id)])

		dataEntryOffset := rawOffset + int(dataOffsets[uint16(id)])
		binary.LittleEndian.PutUint32(data[dataEntryOffset:], resourceRVA+payloadOffsets[uint16(id)])
		binary.LittleEndian.PutUint32(data[dataEntryOffset+4:], 4+uint32(len(resources[uint16(id)])))

		payloadOffset := rawOffset + int(payloadOffsets[uint16(id)])
		binary.LittleEndian.PutUint32(data[payloadOffset:], uint32(len(resources[uint16(id)])))
		copy(data[payloadOffset+4:], resources[uint16(id)])
	}
	return data
}

func verifyNetinstallELFResources(t *testing.T, data, oldKey, newKey []byte) {
	t.Helper()
	pe, err := parseNetinstallPE(data)
	if err != nil {
		t.Fatalf("parse patched PE: %v", err)
	}
	root, err := pe.directoryEntries(0)
	if err != nil {
		t.Fatalf("read PE root resources: %v", err)
	}
	for _, entry := range root {
		if entry.name&0x80000000 != 0 || entry.name != 10 {
			continue
		}
		resources, err := pe.directoryEntries(entry.offset & 0x7fffffff)
		if err != nil {
			t.Fatalf("read RCDATA resources: %v", err)
		}
		for _, resource := range resources {
			id := uint16(resource.name)
			if _, ok := netinstallBootArchitectures[id]; !ok {
				continue
			}
			leaves, err := pe.resourceLeaves(resource.offset&0x7fffffff, 0)
			if err != nil {
				t.Fatalf("read resource %d: %v", id, err)
			}
			for _, leaf := range leaves {
				blob, _, err := pe.resourceData(leaf)
				if err != nil {
					t.Fatalf("read resource %d data: %v", id, err)
				}
				length := binary.LittleEndian.Uint32(blob)
				payload := blob[4 : 4+length]
				stream := Find7zXZData(payload)
				if len(stream) == 0 {
					t.Fatalf("resource %d has no XZ stream", id)
				}
				decoded, err := lzma.Decode(stream)
				if err != nil {
					t.Fatalf("decompress resource %d: %v", id, err)
				}
				if bytes.Contains(decoded, oldKey) || !bytes.Contains(decoded, newKey) {
					t.Fatalf("resource %d does not contain only the new key", id)
				}
			}
		}
	}
}

func netinstallResourcePayload(t *testing.T, data []byte, id uint16) []byte {
	t.Helper()
	blob, _, err := netinstallResourceBlob(t, data, id)
	if err != nil {
		t.Fatalf("read resource %d: %v", id, err)
	}
	length := binary.LittleEndian.Uint32(blob)
	return append([]byte(nil), blob[4:4+length]...)
}

func netinstallResourceDataOffset(t *testing.T, data []byte, id uint16) int {
	t.Helper()
	_, offset, err := netinstallResourceBlob(t, data, id)
	if err != nil {
		t.Fatalf("read resource %d: %v", id, err)
	}
	return offset
}

func netinstallResourceBlob(t *testing.T, data []byte, id uint16) ([]byte, int, error) {
	t.Helper()
	pe, err := parseNetinstallPE(data)
	if err != nil {
		return nil, 0, err
	}
	root, err := pe.directoryEntries(0)
	if err != nil {
		return nil, 0, err
	}
	for _, entry := range root {
		if entry.name&0x80000000 != 0 || entry.name != 10 {
			continue
		}
		resources, err := pe.directoryEntries(entry.offset & 0x7fffffff)
		if err != nil {
			return nil, 0, err
		}
		for _, resource := range resources {
			if resource.name&0x80000000 != 0 || resource.name != uint32(id) {
				continue
			}
			leaves, err := pe.resourceLeaves(resource.offset&0x7fffffff, 0)
			if err != nil {
				return nil, 0, err
			}
			if len(leaves) != 1 {
				return nil, 0, fmt.Errorf("resource has %d language entries", len(leaves))
			}
			return pe.resourceData(leaves[0])
		}
	}
	return nil, 0, fmt.Errorf("resource %d not found", id)
}
