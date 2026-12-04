/*
 * VGMTrans (c) 2002-2024
 * Licensed under the zlib license,
 * refer to the included LICENSE.txt file
 */

#include "base/Types.h"
#include "ScannerManager.h"
#include "SoftCreatSnesSeq.h"

namespace vgmtrans::scanners {
ScannerRegistration<SoftCreatSnesScanner> s_softcreat_snes("SoftCreatSnes", {"spc"});
}

BytePattern SoftCreatSnesScanner::ptnLoadSeq(
	"\x7d\x68\x05\xb0\xfa\xfd\xcd\x00"
	"\xf6\x85\x13\xf0\x0a\xc4\x31\xf6"
	"\x80\x13\xc4\x30\x3f\x38\x06\x3d"
	"\x3d"
	,
	"xx?x?xxx"
	"x??x?x?x"
	"??x?x??x"
	"x"
	,
	25);

BytePattern SoftCreatSnesScanner::ptnVCmdExec(
	"\x3f\x85\x07\x10\x1d\x68\xba\xb0"
	"\x0b\x1c\xfd\xf6\x70\x0b\x2d\xf6"
	"\x6f\x0b\x2d\x6f"
	,
	"x??x?x?x"
	"xxxx??xx"
	"??xx"
	,
	20);

void SoftCreatSnesScanner::scan(RawFile *file, void *info) {
  size_t nFileLength = file->size();
  if (nFileLength == 0x10000) {
    searchForSoftCreatSnesFromARAM(file);
  }
}

void SoftCreatSnesScanner::searchForSoftCreatSnesFromARAM(RawFile *file) {
  SoftCreatSnesVersion version = SOFTCREATSNES_NONE;
  std::string name = file->tag.hasTitle() ? file->tag.title : file->stem();

  u32 ofsLoadSeq;
  u16 addrSeqList;
  u8 songIndexMax;
  u8 headerAlignSize;
  if (file->searchBytePattern(ptnLoadSeq, ofsLoadSeq)) {
    addrSeqList = file->readShort(ofsLoadSeq + 16);

    songIndexMax = file->readByte(ofsLoadSeq + 2);
    if (songIndexMax == 0) {
      return;
    }

    u16 addrStartLow = file->readByte(ofsLoadSeq + 16);
    u16 addrStartHigh = file->readByte(ofsLoadSeq + 9);
    if (addrStartLow > addrStartHigh || addrStartHigh - addrStartLow > songIndexMax) {
      return;
    }
    headerAlignSize = addrStartHigh - addrStartLow;
  } else {
    return;
  }

  u32 ofsVCmdExec;
  u8 VCMD_CUTOFF;
  if (file->searchBytePattern(ptnVCmdExec, ofsVCmdExec)) {
    VCMD_CUTOFF = file->readByte(ofsVCmdExec + 6);
  } else {
    return;
  }

  switch (VCMD_CUTOFF) {
    case 0xb8:
      version = SOFTCREATSNES_V1;
      break;
    case 0xba:
      version = SOFTCREATSNES_V2;
      break;
    case 0xbd:
      version = SOFTCREATSNES_V3;
      break;
    case 0xc7:
      version = SOFTCREATSNES_V4;
      break;
    case 0xc3:
      version = SOFTCREATSNES_V5;
      break;
    default:
      version = SOFTCREATSNES_NONE;
      break;
  }

  for (u8 songIndex = 0; songIndex < headerAlignSize; songIndex++) {
    u32 addrSeqHeader = addrSeqList + songIndex;
    std::string songName = name + " [" + std::to_string(songIndex) + "]";
    pRoot->loadVGMFile<SoftCreatSnesSeq>(file, version, addrSeqHeader, headerAlignSize, songName);
  }
}
