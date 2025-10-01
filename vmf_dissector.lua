-- vmf_dissector.lua
-- VMF dissector with offset search + diagnostics. Strict Table I bit-walk (LSB-first).
-- Finds VMF Message Identification Group (G9) dynamically.

local p_vmf = Proto("vmf", "Variable Message Format (VMF)")

-- Fields
local f_diag           = ProtoField.string("vmf.diag", "VMF Parse Diagnostics")
local f_hdr_byte       = ProtoField.uint8("vmf.hdr_byte", "Application Header Octet 0", base.HEX)
local f_header_version = ProtoField.uint8("vmf.header_version", "Version")
local f_data_comp      = ProtoField.uint8("vmf.data_compression", "Data Compression Type")
local f_fad            = ProtoField.uint8("vmf.fad", "Functional Area Designator (FAD)", base.DEC)
local f_msg_num        = ProtoField.uint8("vmf.msg_num", "Message Number", base.DEC)
local f_msg_id         = ProtoField.string("vmf.msg_id", "VMF Message ID")
local f_body           = ProtoField.bytes("vmf.body", "VMF Body (K-series message)")

p_vmf.fields = {
  f_diag, f_hdr_byte, f_header_version, f_data_comp,
  f_fad, f_msg_num, f_msg_id, f_body
}

-- Friendly names
local vmf_message_names = {
  ["K00.1"] = "Network Monitoring",
  ["K01.1"] = "Free Text",
  ["K01.2"] = "Unit Data Query/response",
  ["K02.4"] = "Call for Fire",
  ["K04.1"] = "Observation Report",
  ["K05.1"] = "Position Report",
  ["K05.17"] = "Overlay",
  ["K05.19"] = "Entity Data"
}

-- helpers: convert tvb to LSB-first bits array (bits[1] = LSB of byte0)
local function tvb_to_bits(tvb)
  local bits = {}
  local blen = tvb:len()
  for byte_idx = 0, blen - 1 do
    local b = tvb(byte_idx,1):uint()
    for bit_in_byte = 0, 7 do
      local bit = math.floor(b / (2 ^ bit_in_byte)) % 2
      bits[#bits + 1] = bit
    end
  end
  return bits
end

-- read n bits starting at pos (1-based index into bits), LSB-first order
local function read_bits(bits, pos, n)
  if not bits or pos == nil or n == nil then return nil, pos end
  if pos + n - 1 > #bits then return nil, pos end
  local val = 0
  local mult = 1
  for i = 0, n - 1 do
    val = val + bits[pos + i] * mult
    mult = mult * 2
  end
  return val, pos + n
end

-- read up to max_chars 7-bit chars (LSB-first char packing). stop on 0x7F (DELETE).
local function read_7bit_string(bits, pos, max_chars)
  local chars = {}
  for i = 1, max_chars do
    local ch, newpos = read_bits(bits, pos, 7)
    if not ch then
      return table.concat(chars), pos
    end
    pos = newpos
    if ch == 0x7F then break end
    table.insert(chars, string.char(ch))
  end
  return table.concat(chars), pos
end

-- Strict parser that walks Table I sequence starting at absolute bit position `start_pos` (1-based).
-- Returns a table: { ok = bool, reason = "...", fad = n, msgnum = n, end_pos = pos }
local function try_parse_tableI(bits, start_pos)
  local pos = start_pos
  local ok, v

  -- 1) Version (4 bits)
  v, pos = read_bits(bits, pos, 4)
  if not v then return {ok=false, reason="truncated:version"} end
  local version = v

  -- 2) FPI for Data Compression (1 bit)
  local fpi_comp
  fpi_comp, pos = read_bits(bits, pos, 1)
  if not fpi_comp then return {ok=false, reason="truncated:FPI_comp"} end
  if fpi_comp == 1 then
    local comp
    comp, pos = read_bits(bits, pos, 2)
    if not comp then return {ok=false, reason="truncated:comp_type"} end
  end

  -- 3) GPI for Originator Address Group (G1)
  local gpi_g1
  gpi_g1, pos = read_bits(bits, pos, 1)
  if not gpi_g1 then return {ok=false, reason="truncated:GPI_G1"} end
  if gpi_g1 == 1 then
    local fpi_urn
    fpi_urn, pos = read_bits(bits, pos, 1)
    if not fpi_urn then return {ok=false, reason="truncated:G1:FPI_URN"} end
    if fpi_urn == 1 then
      local urn
      urn, pos = read_bits(bits, pos, 24)
      if not urn then return {ok=false, reason="truncated:G1:URN"} end
    end
    local fpi_name
    fpi_name, pos = read_bits(bits, pos, 1)
    if not fpi_name then return {ok=false, reason="truncated:G1:FPI_Name"} end
    if fpi_name == 1 then
      local _, newpos = read_7bit_string(bits, pos, 64)
      pos = newpos
    end
  end

  -- 4) GPI Recipient (G2) - repeatable
  local gpi_g2
  gpi_g2, pos = read_bits(bits, pos, 1)
  if not gpi_g2 then return {ok=false, reason="truncated:GPI_G2"} end
  if gpi_g2 == 1 then
    local repeats = 0
    while true do
      repeats = repeats + 1
      if repeats > 32 then return {ok=false, reason="too_many_G2_repeats"} end
      local fpi_urn
      fpi_urn, pos = read_bits(bits, pos, 1)
      if not fpi_urn then return {ok=false, reason="truncated:G2:FPI_URN"} end
      if fpi_urn == 1 then
        local urn; urn, pos = read_bits(bits, pos, 24)
        if not urn then return {ok=false, reason="truncated:G2:URN"} end
      end
      local fpi_name
      fpi_name, pos = read_bits(bits, pos, 1)
      if not fpi_name then return {ok=false, reason="truncated:G2:FPI_Name"} end
      if fpi_name == 1 then
        local _, newpos = read_7bit_string(bits, pos, 64)
        pos = newpos
      end
      local gri, newpos2 = read_bits(bits, pos, 1)
      if not gri then return {ok=false, reason="truncated:G2:GRI"} end
      pos = newpos2
      if gri == 0 then break end
    end
  end

  -- 5) GPI Information (G3) - repeatable
  local gpi_g3
  gpi_g3, pos = read_bits(bits, pos, 1)
  if not gpi_g3 then return {ok=false, reason="truncated:GPI_G3"} end
  if gpi_g3 == 1 then
    local repeats = 0
    while true do
      repeats = repeats + 1
      if repeats > 32 then return {ok=false, reason="too_many_G3_repeats"} end
      local fpi_urn
      fpi_urn, pos = read_bits(bits, pos, 1)
      if not fpi_urn then return {ok=false, reason="truncated:G3:FPI_URN"} end
      if fpi_urn == 1 then
        local urn; urn, pos = read_bits(bits, pos, 24)
        if not urn then return {ok=false, reason="truncated:G3:URN"} end
      end
      local fpi_name
      fpi_name, pos = read_bits(bits, pos, 1)
      if not fpi_name then return {ok=false, reason="truncated:G3:FPI_Name"} end
      if fpi_name == 1 then
        local _, newpos = read_7bit_string(bits, pos, 64)
        pos = newpos
      end
      local gri, newpos2 = read_bits(bits, pos, 1)
      if not gri then return {ok=false, reason="truncated:G3:GRI"} end
      pos = newpos2
      if gri == 0 then break end
    end
  end

  -- 6) FPI header size (1), optional 16-bit header size
  local fpi_hdr_size
  fpi_hdr_size, pos = read_bits(bits, pos, 1)
  if not fpi_hdr_size then return {ok=false, reason="truncated:FPI_hdr_size"} end
  if fpi_hdr_size == 1 then
    local hdr_bits; hdr_bits, pos = read_bits(bits, pos, 16)
    if not hdr_bits then return {ok=false, reason="truncated:hdr_size_val"} end
  end

  -- 7) Future use groups G4..G8 (each GPI, if present group_size(12) then skip bits)
  for gi = 4, 8 do
    local gpi_fu
    gpi_fu, pos = read_bits(bits, pos, 1)
    if not gpi_fu then return {ok=false, reason=("truncated:GPI_future_"..gi)} end
    if gpi_fu == 1 then
      local group_size; group_size, pos = read_bits(bits, pos, 12)
      if not group_size then return {ok=false, reason=("truncated:FU_group_size_"..gi)} end
      pos = pos + group_size
      if pos > #bits + 1 then return {ok=false, reason=("truncated:FU_group_bits_"..gi)} end
    end
  end

  -- 8) GRI for Message Handling Group (R3) (1 bit) - read it but proceed with first R3
  local gri_r3
  gri_r3, pos = read_bits(bits, pos, 1)
  if not gri_r3 then return {ok=false, reason="truncated:GRI_R3"} end

  -- 9) UMF (4 bits)
  local umf
  umf, pos = read_bits(bits, pos, 4)
  if not umf then return {ok=false, reason="truncated:UMF"} end

  -- 10) FPI for Message Standard Version (1 bit) + optional 4 bits
  local fpi_msgstd
  fpi_msgstd, pos = read_bits(bits, pos, 1)
  if not fpi_msgstd then return {ok=false, reason="truncated:FPI_msgstd"} end
  if fpi_msgstd == 1 then
    local ms; ms, pos = read_bits(bits, pos, 4)
    if not ms then return {ok=false, reason="truncated:msgstd"} end
  end

  -- 11) GPI for VMF Message Identification Group (G9)
  local gpi_g9
  gpi_g9, pos = read_bits(bits, pos, 1)
  if not gpi_g9 then return {ok=false, reason="truncated:GPI_G9"} end

  if umf ~= 2 then
    return {ok=false, reason=("UMF not VMF (UMF="..tostring(umf)..")")}
  end

  if gpi_g9 ~= 1 then
    return {ok=false, reason="G9 not present"}
  end

  -- G9 present: read FAD (4 bits) + Message Number (7 bits)
  local fad_bit_pos = pos
  local fad, newpos = read_bits(bits, pos, 4)
  if not fad then return {ok=false, reason="truncated:FAD"} end
  pos = newpos
  local msgnum, newpos2 = read_bits(bits, pos, 7)
  if not msgnum then return {ok=false, reason="truncated:MsgNum"} end
  pos = newpos2

  if msgnum == 0 then return {ok=false, reason="invalid MsgNum (0)"} end

  -- optionally check FPI for subtype (1 bit) and skip 7 bits if present
  local fpi_sub, np = read_bits(bits, pos, 1)
  if fpi_sub then
    pos = np
    if fpi_sub == 1 then
      local _, np2 = read_bits(bits, pos, 7)
      if np2 then pos = np2 end
    end
  end

  return { ok = true, fad = fad, msgnum = msgnum, fad_bit_pos = fad_bit_pos, end_pos = pos, version = version }
end

-- main dissector: tries multiple byte offsets and presents diagnostics
function p_vmf.dissector(buffer, pinfo, tree)
  if buffer:len() == 0 then return end

  pinfo.cols.protocol = "VMF"
  local root = tree:add(p_vmf, buffer(), "Variable Message Format")

  -- show raw first octet when available
  if buffer:len() >= 1 then
    root:add(f_hdr_byte, buffer(0,1))
  end

  local bits = tvb_to_bits(buffer)
  if #bits == 0 then
    root:add_expert_info(PI_MALFORMED, PI_ERROR, "Empty payload")
    return
  end

  local max_search_bytes = math.min(32, buffer:len()-1) -- search up to 32 bytes (safe default)
  if max_search_bytes < 0 then max_search_bytes = 0 end

  local diagnostics = {}
  local found = nil

  for off = 0, max_search_bytes do
    local start_pos = off * 8 + 1
    if start_pos > #bits then break end
    local res = try_parse_tableI(bits, start_pos)
    if res.ok then
      res.found_offset = off
      found = res
      break
    else
      -- record the attempt reason
      table.insert(diagnostics, { offset = off, reason = res.reason, details = res })
    end
  end

  if not found then
    -- Add diagnostics subtree with first few attempts
    local diag_node = root:add(f_diag, "VMF parse diagnostics: no valid VMF message found")
    -- show a few attempts
    for i = 1, math.min(#diagnostics, 12) do
      local a = diagnostics[i]
      diag_node:add(string.format("attempt offset=%d: %s", a.offset, a.reason))
    end
    -- hint to user
    diag_node:add("Hint: If VMF is wrapped in a Segmentation/Reassembly (S/R) header or other wrapper, try increasing search window or register dissector on the correct port/layer.")
    pinfo.cols.info = "VMF: message ID not found (see diagnostics)"
    return
  end

  -- We found a valid VMF message at `found.found_offset` bytes
  local off = found.found_offset
  local fad = found.fad
  local msgnum = found.msgnum
  local msg_id_str = string.format("K%02d.%d", fad, msgnum)
  local name = vmf_message_names[msg_id_str]

  local info_text = "VMF found at byte offset " .. tostring(off) .. " => " .. msg_id_str
  if name then info_text = info_text .. " - " .. name end
  pinfo.cols.info = info_text

  -- Add parsed fields to the tree
  local subtree = root:add(p_vmf, buffer(off, buffer:len()-off), "VMF (found @ byte " .. tostring(off) .. ")")
  subtree:add(f_header_version, tostring(found.version))
  subtree:add(f_fad, fad)
  subtree:add(f_msg_num, msgnum)
  if name then
    subtree:add(f_msg_id, msg_id_str .. " (" .. name .. ")")
  else
    subtree:add(f_msg_id, msg_id_str)
  end

  -- compute header end byte from absolute end_pos (bits)
  local header_bytes = math.ceil(found.end_pos / 8)  -- number of bytes from start of buffer to end of header
  if header_bytes < off then header_bytes = off end
  if header_bytes > buffer:len() then header_bytes = buffer:len() end

  if buffer:len() > header_bytes then
    subtree:add(f_body, buffer(header_bytes, buffer:len() - header_bytes))
  end
end

-- register for demo ports (change as needed)
local udp_table = DissectorTable.get("udp.port")
udp_table:add(1581, p_vmf)
local tcp_table = DissectorTable.get("tcp.port")
tcp_table:add(6000, p_vmf)
