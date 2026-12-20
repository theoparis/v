module linker

// Mini ld64: lays the parsed armv7/arm64 objects out in the single-object form
// that Linker expects, resolves symbols and relocations, then lets Linker emit
// the executable (load commands, stubs, GOT, bind info, code signature).

// Regions of the merged object. Linker places text, then str, then data.
const ld_kind_none = 0
const ld_kind_text = 1 // __TEXT,__text: MachOObject.text_data, symbols in sect 1
const ld_kind_str = 2 // other __TEXT data: MachOObject.str_data, symbols in sect 2
const ld_kind_data = 3 // __DATA*: MachOObject.data_data, symbols in sect 3

// Fixup is an absolute pointer in a non-text region, or one half of an armv7
// movw/movt pair. Its value depends on final addresses, so it is applied after
// the first layout pass.
struct Fixup {
mut:
	kind   int
	off    int
	target int
	addend i64
	// is_pair marks the second word of a movw/movt pair: it holds the high half.
	is_pair bool
	// arm_mode means the instruction is a 32-bit ARM encoding, not Thumb-2.
	arm_mode bool
	// scattered marks a SECTDIFF pointer whose target and addend come from the pair.
	scattered bool
	// from_extern means the half's own entry was an external symbol reference.
	from_extern bool
	width       int // bytes of the patched field: 4 for armv7 words, 8 for arm64 pointers
}

// LinkInput is one command-line file: an object (.o) or an archive (.a).
pub struct LinkInput {
pub:
	path string
	data []u8
}

// LinkOptions describes one link.
pub struct LinkOptions {
pub:
	ident      string // code-signature identifier
	entry      string = '_main'
	frameworks []string
	inputs     []LinkInput
	// platform is the LC_BUILD_VERSION platform (1 macOS, 2 iOS).
	platform u32 = 1
}

// Placement says where a kept input section landed.
struct Placement {
	kind int
	off  int // offset within its region's bytes
}

// Slot is a symbol's region and its value in the merged object's convention.
// sect is the 1-based section ordinal in the merged object: kind is the region
// the bytes live in, while sect is the section the symbol says it is in.
struct Slot {
	kind  int
	sect  u8
	value u64
}

// arm relocation types (mach-o/arm/reloc.h)
const arm_reloc_vanilla = 0
const arm_reloc_pair = 1
const arm_reloc_sectdiff = 2
const arm_reloc_local_sectdiff = 3
const arm_reloc_branch24 = 4
const arm_reloc_thumb_branch22 = 5
const arm_reloc_thumb_branch32 = 6
const arm_reloc_thumb_movw = 7
const arm_reloc_thumb_movt = 8
const arm_reloc_arm_movw = 9
const arm_reloc_arm_movt = 10
const arm_reloc_half = 11
const arm_reloc_half_sectdiff = 12
const arm_reloc_thumb32_bl = 14

// link_executable links the inputs and returns the bytes of an armv7 or arm64
// executable. The first input decides the architecture.
pub fn link_executable(opts LinkOptions) ![]u8 {
	if opts.inputs.len == 0 {
		return error('no input files')
	}
	mut eager := []ObjectFile{}
	mut lazy := []ObjectFile{}
	for input in opts.inputs {
		if is_archive(input.data) {
			members := read_archive(input.path, input.data)!
			lazy << members
		} else {
			eager << parse_object(input.path, input.data)!
		}
	}
	objs := select_members(eager, lazy, opts.entry)
	return build_executable(objs, opts)
}

// select_members keeps every object given directly, plus the archive members
// needed to satisfy undefined globals, iterating to a fixed point (ld64 rules).
fn select_members(eager []ObjectFile, lazy []ObjectFile, entry string) []ObjectFile {
	mut defined := map[string]bool{}
	mut undefined := map[string]bool{}
	for o in eager {
		note_globals(o, mut defined, mut undefined)
	}
	if entry !in defined {
		undefined[entry] = true
	}
	mut taken := []bool{len: lazy.len}
	mut picked := []ObjectFile{}
	for {
		mut progress := false
		for i, m in lazy {
			if taken[i] || !defines_any(m, undefined) {
				continue
			}
			taken[i] = true
			progress = true
			picked << m
			note_globals(m, mut defined, mut undefined)
		}
		if !progress {
			break
		}
	}
	mut out := eager.clone()
	out << picked
	return out
}

fn is_global_def(s ObjSymbol) bool {
	return (s.type_ & ld_n_ext) != 0 && (s.type_ & ld_n_pext) == 0 && (s.type_ & ld_n_stab) == 0
		&& (s.type_ & ld_n_type) == ld_n_sect && s.sect != 0
}

fn is_global_undef(s ObjSymbol) bool {
	return (s.type_ & ld_n_ext) != 0 && (s.type_ & ld_n_stab) == 0
		&& (s.type_ & ld_n_type) == ld_n_undf && s.sect == 0 && s.name != ''
}

fn note_globals(o ObjectFile, mut defined map[string]bool, mut undefined map[string]bool) {
	for s in o.symbols {
		if is_global_def(s) {
			defined[s.name] = true
			undefined.delete(s.name)
		}
	}
	for s in o.symbols {
		if is_global_undef(s) && s.name !in defined {
			undefined[s.name] = true
		}
	}
}

fn defines_any(o ObjectFile, undefined map[string]bool) bool {
	for s in o.symbols {
		if is_global_def(s) && s.name in undefined {
			return true
		}
	}
	return false
}

// build_executable does the merge and runs Linker twice: once to learn the
// final addresses, then again after pointer fixups are written into the data.
fn build_executable(objs []ObjectFile, opts LinkOptions) ![]u8 {
	// 1. Place every kept section into its region, in command-line order.
	mut places := [][]Placement{}
	mut text_len := 0
	mut str_len := 0
	mut data_len := 0
	for o in objs {
		mut ps := []Placement{len: o.sections.len}
		for si, sec in o.sections {
			kind := classify_section(o.path, sec)!
			if kind == ld_kind_none {
				continue
			}
			if sec.align > 14 {
				return error('${o.path}: section ${sec.sectname} has an alignment that is too large')
			}
			align := 1 << int(sec.align)
			size := int(sec.size)
			if kind == ld_kind_text {
				if align > 16 {
					return error('${o.path}: __text alignment above 16 is not supported')
				}
				text_len = align_up(text_len, align)
				ps[si] = Placement{
					kind: kind
					off:  text_len
				}
				text_len += size
			} else if kind == ld_kind_str {
				if align > 16 {
					return error('${o.path}: ${sec.sectname} alignment above 16 is not supported')
				}
				str_len = align_up(str_len, align)
				ps[si] = Placement{
					kind: kind
					off:  str_len
				}
				str_len += size
			} else {
				data_len = align_up(data_len, align)
				ps[si] = Placement{
					kind: kind
					off:  data_len
				}
				data_len += size
			}
		}
		places << ps
	}
	// Object-space bases, using the same conventions as MachOObject.write():
	// sect 1 values are text offsets, sect 2 values start at the text length,
	// and sect 3 values start at data_base.
	str_base := align_up(text_len, 16)
	data_base := str_base + str_len

	// 2. Copy section bytes into the regions. Zero-fill bytes stay zero.
	mut text_bytes := []u8{len: str_base}
	mut str_bytes := []u8{len: str_len}
	mut data_bytes := []u8{len: data_len}
	for oi, o in objs {
		for si, sec in o.sections {
			p := places[oi][si]
			if p.kind == ld_kind_none || sec.data.len == 0 {
				continue
			}
			if p.kind == ld_kind_text {
				put_bytes(mut text_bytes, p.off, sec.data)
			} else if p.kind == ld_kind_str {
				put_bytes(mut str_bytes, p.off, sec.data)
			} else {
				put_bytes(mut data_bytes, p.off, sec.data)
			}
		}
	}

	// 3. Symbols. Globals are merged by name. File-local symbols get a per-object name.
	mut syms := []Symbol{}
	mut gmap := map[string]int{}
	mut gpath := map[string]string{}
	mut symmap := [][]int{}
	for o in objs {
		symmap << []int{len: o.symbols.len, init: -1}
	}
	for oi, o in objs {
		for s in o.symbols {
			if (s.type_ & ld_n_stab) != 0 || (s.type_ & ld_n_ext) == 0 || (s.type_ & ld_n_pext) != 0 {
				continue
			}
			if (s.type_ & ld_n_type) == ld_n_sect {
				si := int(s.sect) - 1
				if s.sect == 0 || si >= o.sections.len {
					return error('${o.path}: symbol ${s.name} has a bad section index')
				}
				p := places[oi][si]
				if p.kind == ld_kind_none {
					continue
				}
				sl := symbol_slot(o.path, o.sections[si], p, s, str_base, data_base)!
				new_sym := Symbol{
					name:  s.name
					type_: u8(ld_n_sect | ld_n_ext)
					sect:  sl.sect
					desc:  s.desc
					value: sl.value
				}
				if idx := gmap[s.name] {
					ex := syms[idx]
					if ex.sect == 0 || (is_weak(ex) && !is_weak(new_sym)) {
						syms[idx] = new_sym
						gpath[s.name] = o.path
					} else if !is_weak(ex) && !is_weak(new_sym) {
						return error("duplicate symbol '${s.name}' in:\n    ${gpath[s.name]}\n    ${o.path}")
					}
				} else {
					gmap[s.name] = syms.len
					gpath[s.name] = o.path
					syms << new_sym
				}
			} else if (s.type_ & ld_n_type) == ld_n_undf {
				if s.value != 0 {
					return error("common symbol '${s.name}' is not supported; compile with -fno-common")
				}
				if s.name !in gmap {
					gmap[s.name] = syms.len
					syms << Symbol{
						name:  s.name
						type_: u8(ld_n_ext)
						sect:  0
						desc:  s.desc
						value: 0
					}
				}
			} else {
				return error('${o.path}: absolute symbol ${s.name} is not supported')
			}
		}
	}
	// Every global occurrence maps to its merged symbol, by name.
	for oi, o in objs {
		for si, s in o.symbols {
			if (s.type_ & ld_n_stab) == 0 && (s.type_ & ld_n_ext) != 0 && (s.type_ & ld_n_pext) == 0 {
				if idx := gmap[s.name] {
					symmap[oi][si] = idx
				}
			}
		}
	}
	// File-local symbols (static and private-extern definitions).
	for oi, o in objs {
		for si, s in o.symbols {
			if (s.type_ & ld_n_stab) != 0 {
				continue
			}
			if (s.type_ & ld_n_ext) != 0 && (s.type_ & ld_n_pext) == 0 {
				continue
			}
			if (s.type_ & ld_n_type) != ld_n_sect || s.sect == 0 || int(s.sect) > o.sections.len {
				continue
			}
			si_sec := int(s.sect) - 1
			p := places[oi][si_sec]
			if p.kind == ld_kind_none {
				continue
			}
			sl := symbol_slot(o.path, o.sections[si_sec], p, s, str_base, data_base)!
			symmap[oi][si] = syms.len
			syms << Symbol{
				name:  '${s.name}@${oi}'
				type_: u8(ld_n_sect)
				sect:  sl.sect
				desc:  s.desc
				value: sl.value
			}
		}
	}

	// 4. Relocations. Text relocations go to Linker. Pointer relocations in
	// str and data are recorded as fixups for the second pass.
	mut m := MachOObject.new()
	mut fixups := []Fixup{}
	mut synth := map[string]int{}
	is_64 := objs[0].is_64
	for oi, o in objs {
		for si, sec in o.sections {
			p := places[oi][si]
			if p.kind == ld_kind_none || sec.relocs.len == 0 {
				continue
			}
			if is_64 {
				merge_relocs_64(o, oi, sec, p, symmap, mut syms, mut synth, mut m, mut fixups,
					mut text_bytes)!
			} else {
				merge_relocs_32(o, oi, sec, p, symmap, syms, mut m, mut fixups)!
			}
		}
	}

	entry_idx := gmap[opts.entry] or { -1 }
	if entry_idx < 0 || syms[entry_idx].sect == 0 {
		return error('undefined symbol: ${opts.entry}')
	}

	// Anchor for Linker's data-base computation (it uses the lowest sect-3 value).
	syms << Symbol{
		name:  'l_ld64_data_base'
		type_: u8(ld_n_sect)
		sect:  3
		value: u64(data_base)
	}

	m.text_data = text_bytes
	m.str_data = str_bytes
	m.data_data = data_bytes
	m.symbols = syms

	// 5. First layout pass: addresses don't depend on the bytes, only on sizes.
	mut layout := Linker.new(m)
	layout.frameworks = opts.frameworks
	layout.platform = opts.platform
	layout.is_64 = is_64
	layout.link_bytes(opts.ident, opts.entry)
	for f in fixups {
		t := syms[f.target]
		if t.sect == 0 {
			return error("undefined symbol '${t.name}' is referenced from a pointer; it must be defined")
		}
		target_addr := sym_address(layout, t, data_base)
		value := i64(target_addr) + f.addend
		mut buf := if f.kind == ld_kind_text {
			m.text_data
		} else if f.kind == ld_kind_str {
			m.str_data
		} else {
			m.data_data
		}
		// f.off is in merged-object coordinates; the buffer starts at its region.
		// sect 2 values start at str_base, sect 3 at data_base; text at 0.
		region_base := if f.kind == ld_kind_str {
			str_base
		} else if f.kind == ld_kind_data {
			data_base
		} else {
			0
		}
		at := f.off - region_base
		if f.width == 8 {
			addend := rd_u64(buf, at)!
			put_u64_le(mut buf, f.off, u64(value) + addend)
		} else {
			instr := rd_u32(buf, at)!
			half := if f.is_pair { u32((value >> 16) & 0xffff) } else { u32(value & 0xffff) }
			if f.arm_mode {
				// ARM data-processing: the immediate is the low 12 bits.
				put_u32_le(mut buf, at, (instr & 0xfff00000) | half)
			} else {
				// Thumb-2: imm4 in bits 15..12, i in bit 10, imm3 in bits 9..8, imm8.
				patched := (instr & 0x8f00f000) | ((half & 0xf000) << 4) | ((half & 0x0800) << 5) |
					((half & 0x0700) << 4) | (half & 0x00ff)
				put_u32_le(mut buf, at, patched)
			}
		}
	}

	// 6. Second pass: the real executable.
	mut exe := Linker.new(m)
	exe.frameworks = opts.frameworks
	exe.platform = opts.platform
	exe.is_64 = is_64
	return exe.link_bytes(opts.ident, opts.entry)
}

// merge_relocs_64 merges the relocations of one arm64 section.
fn merge_relocs_64(o ObjectFile, oi int, sec ObjSection, p Placement, symmap [][]int, mut syms []Symbol, mut synth map[string]int, mut m MachOObject, mut fixups []Fixup, mut text_bytes []u8) ! {
	mut pending := u64(0) // from ARM64_RELOC_ADDEND, applies to the next reloc
	for r in sec.relocs {
		if r.type_ == ld_reloc_addend {
			pending = u64(r.symnum)
			continue
		}
		if !r.extern {
			return error('${o.path}: section-relative relocation in ${sec.segname},${sec.sectname} is not supported')
		}
		if int(r.symnum) >= o.symbols.len {
			return error('${o.path}: relocation refers to symbol index ${r.symnum}, which is out of range')
		}
		mut target := symmap[oi][int(r.symnum)]
		if target < 0 {
			return error('${o.path}: relocation against ${o.symbols[int(r.symnum)].name}, which lives in a discarded section')
		}
		if pending != 0 {
			target = synthetic_addend(mut syms, mut synth, target, pending)!
			pending = 0
		}
		rtype := int(r.type_)
		off := p.off + int(r.addr)
		if p.kind == ld_kind_text {
			defined := syms[target].sect != 0
			mut new_type := rtype
			if rtype == arm64_reloc_got_load_page21 && defined {
				// ADRP to the GOT entry becomes ADRP to the symbol itself.
				new_type = arm64_reloc_page21
			} else if rtype == arm64_reloc_got_load_pageoff12 && defined {
				// LDR Xt, [Xn, GOT@PAGEOFF] becomes ADD Xt, Xn, PAGEOFF.
				instr := rd_u32(text_bytes, off)!
				if (instr & 0xFFC00000) != 0xF9400000 {
					return error('${o.path}: GOT load that is not a 64-bit LDR cannot be relaxed')
				}
				put_u32_le(mut text_bytes, off, (instr & 0x003FFFFF) | 0x91000000)
				new_type = arm64_reloc_pageoff12
			} else if rtype != arm64_reloc_branch26 && rtype != arm64_reloc_page21 && rtype != arm64_reloc_pageoff12 && rtype != arm64_reloc_got_load_page21 && rtype != arm64_reloc_got_load_pageoff12 {
				return error('${o.path}: relocation type ${rtype} in __text is not supported')
			}
			m.relocs << RelocationInfo{
				addr:    off
				sym_idx: target
				pcrel:   r.pcrel
				length:  2
				extern:  true
				type_:   new_type
			}
		} else {
			if rtype != ld_reloc_unsigned || r.length != 3 {
				return error('${o.path}: relocation type ${rtype} in ${sec.sectname} is not supported (only 64-bit pointers)')
			}
			fixups << Fixup{
				kind:   p.kind
				off:    off
				target: target
				width:  8
			}
		}
	}
}

// merge_relocs_32 merges the relocations of one armv7 section. ARM_RELOC_VANILLA
// in __text becomes a branch relocation for Linker; in other sections it is a
// pointer fixup. movw/movt halves are patched directly after layout, using the
// addend of the following ARM_RELOC_PAIR.
fn merge_relocs_32(o ObjectFile, oi int, sec ObjSection, p Placement, symmap [][]int, syms []Symbol, mut m MachOObject, mut fixups []Fixup) ! {
	// Half state: a HALF/HALF_SECTDIFF is followed by a PAIR. For SECTDIFF the
	// pair's r_value is the target and its r_address the origin; the addend is
	// the encoded value minus (target - origin), as ld64 computes it.
	mut half_index := -1
	mut half_addr := u32(0)
	mut half_target := -1
	// A Thumb BL is BR22 followed by a PAIR holding the target address.
	mut branch_index := -1
	// A scattered pointer is followed by a PAIR holding its target.
	mut ptr_index := -1
	for r in sec.relocs {
		if r.type_ == arm_reloc_pair {
			if branch_index >= 0 {
				b := m.relocs[branch_index]
				if b.sym_idx < 0 {
					target32 := section_reloc_target(o, oi, symmap, syms, r.addr)
					if target32 < 0 {
						return error('${o.path}: section-relative branch at ${r.addr} in ${sec.segname},${sec.sectname} has no symbol')
					}
					m.relocs[branch_index] = RelocationInfo{
						addr:    b.addr
						sym_idx: target32
						pcrel:   b.pcrel
						length:  b.length
						extern:  b.extern
						type_:   b.type_
					}
				}
				branch_index = -1
			}
			if ptr_index >= 0 {
				// Scattered pointer: the pair's value is the target.
				mut f := fixups[ptr_index]
				target := section_reloc_target(o, oi, symmap, syms, r.symnum)
				if target < 0 {
					return error('${o.path}: section-relative pointer at ${r.symnum} in ${sec.segname},${sec.sectname} has no symbol')
				}
				f.target = target
				fixups[ptr_index] = f
				ptr_index = -1
			}
			if half_index >= 0 {
				mut f := fixups[half_index]
				mut target := half_target
				mut addend := i64(0)
				if f.is_pair && r.scattered {
					// SECTDIFF: the pair's value is the target address and its
					// address the origin the addend is relative to.
					if target < 0 {
						target = section_reloc_target(o, oi, symmap, syms, u32(r.symnum -
							u32(o.sections[0].addr)))
						if target < 0 {
							return error('${o.path}: section-relative relocation at ${r.symnum} in ${sec.segname},${sec.sectname} has no symbol')
						}
					}
					dst := pair_encoded_value(sec, f.off - p.off, f.is_pair, r.addr)
					addend = i64(dst) - (i64(r.symnum) - i64(r.addr))
				} else {
					// Plain HALF: the instruction and the pair's address encode
					// the value; for an extern half the target is already known.
					dst := pair_encoded_value(sec, f.off - p.off, f.is_pair, r.addr)
					if target < 0 && !f.from_extern {
						// A local half names its target by address: the pair's
						// address, or the encoded value when that is not a symbol.
						target = section_reloc_target(o, oi, symmap, syms, r.addr)
						if target < 0 {
							target = section_reloc_target(o, oi, symmap, syms, dst)
						}
						if target < 0 {
							return error('${o.path}: (half) section-relative relocation at ${r.addr} in ${sec.segname},${sec.sectname} has no symbol')
						}
					}
					addend = i64(dst)
				}
				f.target = target
				f.addend = addend
				fixups[half_index] = f
			}
			half_index = -1
			half_target = -1
			continue
		}
		rtype := int(r.type_)
		mut target := -1
		if r.scattered && (rtype == arm_reloc_sectdiff || rtype == arm_reloc_vanilla) {
			// Scattered SECTDIFF in data: a pointer fixup to the pair's value.
			fixups << Fixup{
				kind:   p.kind
				off:    p.off + int(r.addr)
				target: -1
				width:  4
			}
			ptr_index = fixups.len - 1
			// Mark it as waiting for its pair.
			mut f := fixups[ptr_index]
			f.scattered = true
			fixups[half_index] = f
			continue
		}
		if r.extern {
			if int(r.symnum) >= o.symbols.len {
				return error('${o.path}: relocation refers to symbol index ${r.symnum}, which is out of range')
			}
			target = symmap[oi][int(r.symnum)]
			if target < 0 {
				return error('${o.path}: relocation against ${o.symbols[int(r.symnum)].name}, which lives in a discarded section')
			}
		}
		off := p.off + int(r.addr)
		if p.kind == ld_kind_text && rtype == arm_reloc_vanilla && r.pcrel {
			m.relocs << RelocationInfo{
				addr:    off
				sym_idx: target
				pcrel:   true
				length:  2
				extern:  true
				type_:   arm_reloc_branch24
			}
			continue
		}
		if p.kind == ld_kind_text && (rtype == arm_reloc_thumb_branch22 || rtype == arm_reloc_thumb_branch32) {
			branch_index = m.relocs.len
			m.relocs << RelocationInfo{
				addr:    off
				sym_idx: target
				pcrel:   true
				length:  2
				extern:  true
				type_:   rtype
			}
			continue
		}
		if rtype == arm_reloc_half || rtype == arm_reloc_half_sectdiff || rtype == arm_reloc_arm_movw
			|| rtype == arm_reloc_arm_movt {
			half_index = fixups.len
			half_addr = r.addr
			half_target = target
			fixups << Fixup{
				kind:        p.kind
				off:         off
				target:      target
				is_pair:     rtype == arm_reloc_half_sectdiff || rtype == arm_reloc_arm_movt
				arm_mode:    rtype == arm_reloc_arm_movw || rtype == arm_reloc_arm_movt
				from_extern: r.extern
				width:       4
			}
			continue
		}
		if rtype == arm_reloc_vanilla {
			if target < 0 {
				target = section_reloc_target(o, oi, symmap, syms, r.addr)
				if target < 0 {
					return error('${o.path}: (half) section-relative relocation at ${r.addr} in ${sec.segname},${sec.sectname} has no symbol')
				}
			}
			fixups << Fixup{
				kind:   p.kind
				off:    off
				target: target
				width:  4
			}
			continue
		}
		return error('${o.path}: relocation type ${rtype} in ${sec.segname},${sec.sectname} is not supported')
	}
}

// pair_encoded_value reconstructs the 32-bit value a movw/movt pair encodes, so
// a SECTDIFF half can recover its addend. The instruction holds one half and the
// pair's address the other: a high half (movt) instruction holds the low 16.
fn pair_encoded_value(sec ObjSection, at int, is_high bool, pair_addr u32) u32 {
	if at < 0 || at + 4 > sec.data.len {
		return 0
	}
	instr := rd_u32(sec.data, at) or { u32(0) }
	mut val := u32(0)
	if (instr & 0x0ff00000) == 0x03000000 || (instr & 0x0ff00000) == 0x03400000 {
		// ARM movw/movt: imm4:imm12
		val = (((instr >> 16) & 0xf) << 12) | (instr & 0xfff)
	} else {
		// Thumb-2 movw/movt: imm4:i:imm3:imm8
		i := (instr >> 10) & 1
		imm4 := instr & 0xf
		imm3 := (instr >> 28) & 0x7
		imm8 := (instr >> 16) & 0xff
		val = (imm4 << 12) | (i << 11) | (imm3 << 8) | imm8
	}
	other := pair_addr & 0xffff
	return if is_high { (other << 16) | val } else { (val << 16) | other }
}

// section_reloc_target resolves a section-relative armv7 relocation: its
// address is the target's offset in the section, so it returns the merged
// symbol defined at that offset in this object.
fn section_reloc_target(o ObjectFile, oi int, symmap [][]int, syms []Symbol, addr u32) int {
	for si, s in o.symbols {
		if (s.type_ & ld_n_stab) != 0 || s.sect == 0 || (s.type_ & ld_n_type) != ld_n_sect {
			continue
		}
		if int(s.value - o.sections[int(s.sect) - 1].addr) != int(addr) {
			continue
		}
		if symmap[oi][si] >= 0 {
			return symmap[oi][si]
		}
		// File-local symbols are appended as '<name>@<object index>'.
		local := '${s.name}@${oi}'
		for i, m in syms {
			if m.name == local {
				return i
			}
		}
	}
	// A zerofill section may have no symbol of its own: use the first symbol
	// in the section that contains addr, offset by the section base.
	for si, s in o.symbols {
		if (s.type_ & ld_n_stab) != 0 || s.sect == 0 || (s.type_ & ld_n_type) != ld_n_sect {
			continue
		}
		sec := o.sections[int(s.sect) - 1]
		if sec.addr <= u64(addr) && u64(addr) < sec.addr + sec.size && symmap[oi][si] >= 0 {
			return symmap[oi][si]
		}
	}
	return -1
}

fn classify_section(path string, sec ObjSection) !int {
	mut kind := ld_kind_none
	if sec.segname == '__TEXT' {
		if sec.sectname == '__text' {
			kind = ld_kind_text
		} else if sec.sectname == '__eh_frame' || sec.sectname == '__unwind_info'
			|| sec.sectname == '__compact_unwind' {
			kind = ld_kind_none
		} else {
			kind = ld_kind_str
		}
	} else if sec.segname == '__DATA' || sec.segname == '__DATA_CONST' {
		kind = ld_kind_data
	}
	if kind == ld_kind_none {
		return kind
	}
	sect_type := sec.flags & 0xff
	if sect_type == ld_sect_tls_regular || sect_type == ld_sect_tls_zerofill
		|| sect_type == ld_sect_tls_variables || sect_type == ld_sect_tls_init_fp {
		return error('${path}: thread-local section ${sec.segname},${sec.sectname} is not supported')
	}
	return kind
}

// symbol_slot maps a symbol defined in a kept section to its region and its
// value in the merged object's convention.
fn symbol_slot(path string, sec ObjSection, p Placement, s ObjSymbol, str_base int, data_base int) !Slot {
	// 32-bit objects may leave the section address 0; symbol values are then
	// plain offsets into the section.
	sec_addr := if sec.addr == 0 { s.value } else { sec.addr }
	if s.value < sec_addr {
		return error('${path}: symbol ${s.name} lies before its section')
	}
	within := p.off + int(s.value - sec_addr)
	if p.kind == ld_kind_text {
		return Slot{
			kind:  p.kind
			sect:  s.sect
			value: u64(within)
		}
	}
	if p.kind == ld_kind_str {
		return Slot{
			kind:  p.kind
			sect:  s.sect
			value: u64(str_base + within)
		}
	}
	return Slot{
		kind:  p.kind
		sect:  s.sect
		value: u64(data_base + within)
	}
}

fn is_weak(s Symbol) bool {
	return (s.desc & ld_n_weak_def) != 0
}

// synthetic_addend returns a file-local symbol at target+addend, for relocations
// preceded by ARM64_RELOC_ADDEND. Linker has no addend field, so the addend is
// folded into the symbol it points at.
fn synthetic_addend(mut syms []Symbol, mut cache map[string]int, target int, addend u64) !int {
	t := syms[target]
	if t.sect == 0 {
		return error("addend applied to undefined symbol '${t.name}' is not supported")
	}
	key := '${t.name}+${addend}'
	if idx := cache[key] {
		return idx
	}
	idx := syms.len
	syms << Symbol{
		name:  key
		type_: u8(ld_n_sect)
		sect:  t.sect
		desc:  0
		value: t.value + addend
	}
	cache[key] = idx
	return idx
}

// sym_address returns the final virtual address Linker gives a merged symbol.
fn sym_address(l &Linker, s Symbol, data_base int) u64 {
	if s.sect == 3 {
		return l.data_vmaddr + (s.value - u64(data_base))
	}
	return l.text_vmaddr + u64(l.code_start) + s.value
}

fn align_up(v int, a int) int {
	return (v + a - 1) / a * a
}

fn put_bytes(mut dst []u8, off int, src []u8) {
	for i, b in src {
		dst[off + i] = b
	}
}

fn put_u32_le(mut dst []u8, off int, v u32) {
	for i in 0 .. 4 {
		shift := u32(8 * i)
		dst[off + i] = u8(v >> shift)
	}
}

fn put_u64_le(mut dst []u8, off int, v u64) {
	for i in 0 .. 8 {
		shift := u64(8 * i)
		dst[off + i] = u8(v >> shift)
	}
}
