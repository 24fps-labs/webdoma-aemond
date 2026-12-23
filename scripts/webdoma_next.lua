local mp = require 'mp'
local utils = require 'mp.utils'
local options = require 'mp.options'

local cfg = {
  key = "n",
  enabled = false,
}
options.read_options(cfg, "webdoma")

local nextData = nil
local overlay = nil
local btn_rect = { x0 = 0, y0 = 0, x1 = 0, y1 = 0, bw = 0, bh = 0 }
local hover = false
local shown = false
local overlayBindingsOn = false
local nextKeyBound = false
local lastHoverCheck = 0

local function log(line)
  local f = io.open("/tmp/webdoma_next.log", "a")
  if not f then return end
  f:write(os.date("[%H:%M:%S] ") .. line .. "\n")
  f:close()
end
log("init (new dumb-ui)")

-- ─── User UI Adjustments ─────────────────────────────────────────────────────

local function update_rect(w, h)
  local x0, y0 = math.floor(w - 210), math.floor(h - 130)
  if x0 < 0 then x0 = 0 end
  if y0 < 0 then y0 = 0 end
  local bw, bh = 180, 65
  local x1, y1 = x0 + bw, y0 + bh
  btn_rect = { x0 = x0, y0 = y0, x1 = x1, y1 = y1, bw = bw, bh = bh }
end

local function episode_label()
  if not nextData then return " Next" end
  local s, e = nextData.season_number, nextData.episode_number
  if e == nil then return " Next" end
  if s then return string.format(" S%02dE%02d", s, e) end
  return string.format(" E%02d", e)
end

local function render()
  if not shown then return end
  local w, h = mp.get_osd_size()
  if not w or not h or w <= 0 or h <= 0 then return end
  update_rect(w, h)

  local alpha = hover and "&H00&" or "&H26&"
  if not overlay then overlay = mp.create_osd_overlay("ass-events") end
  local bw = btn_rect.bw
  local bh = btn_rect.bh
  overlay.data = string.format(
    "{\\an7\\pos(%d,%d)\\p1\\1a&HFF&\\3c&HFFFFFF&\\3a%s\\bord2}m 0 0 l %d 0 l %d %d l 0 %d l 0 0{\\p0}\n" ..
    "{\\an7\\pos(%d,%d)\\fs36\\b1\\1c&HFFFFFF&\\3c&H000000&\\bord2\\1a%s}%s",
    btn_rect.x0, btn_rect.y0, alpha, bw, bw, bh, bh,
    btn_rect.x0 + 20, btn_rect.y0 + 12, alpha, episode_label()
  )
  overlay.res_x, overlay.res_y = w, h
  overlay:update()
end

-- ─── Hit Testing ─────────────────────────────────────────────────────────────

local function inside_btn(x, y)
  return x >= btn_rect.x0 and x <= btn_rect.x1
     and y >= btn_rect.y0 and y <= btn_rect.y1
end

local function mouse_in_btn()
  local mouse = mp.get_property_native("mouse-pos")
  if not mouse or not mouse.hover then return false end
  local w, h = mp.get_osd_size()
  if not w or not h or w <= 0 or h <= 0 then return false end
  update_rect(w, h)
  return inside_btn(mouse.x, mouse.y) or inside_btn(mouse.x * w, mouse.y * h)
end

-- ─── Interaction ─────────────────────────────────────────────────────────────

local function on_next()
  log("on_next shown=" .. tostring(shown) .. " -> script-message webdoma-play-next")
  mp.commandv("script-message", "webdoma-play-next")
end

local function ensure_next_binding()
  if nextKeyBound then return end
  if not cfg.key or cfg.key == "" then return end
  mp.add_key_binding(cfg.key, "webdoma-next", on_next)
  nextKeyBound = true
  log("bound key=" .. tostring(cfg.key))
end

local function hide_overlay()
  if shown and overlay then overlay:remove() end
  shown = false
  hover = false
  nextData = nil
  if overlayBindingsOn then
    mp.remove_key_binding("webdoma-click")
    mp.remove_key_binding("webdoma-hover")
    overlayBindingsOn = false
  end
end

-- ─── IPC Handlers (Commanded by aemond) ──────────────────────────────────────

mp.register_script_message("webdoma-enable", function()
  ensure_next_binding()
end)

mp.register_script_message("webdoma-show-overlay", function(dataJson)
  local parsed = utils.parse_json(dataJson)
  if not parsed then
    log("show-overlay: bad json")
    return
  end
  nextData = parsed
  ensure_next_binding()
  log("show-overlay shown=" .. tostring(shown) .. " label=" .. tostring(parsed.episode_number))

  if shown then
    render()
    return
  end
  shown = true

  local w, h = mp.get_osd_size()
  if w and h and w > 0 and h > 0 then update_rect(w, h) end

  mp.add_forced_key_binding("MBTN_LEFT", "webdoma-click", function(event)
    if not shown then return end
    if event.event ~= "down" and event.event ~= "press" then return end
    if mouse_in_btn() then
      on_next()
    end
  end, { complex = true })

  mp.add_forced_key_binding("MOUSE_MOVE", "webdoma-hover", function()
    if not shown then return end
    local t = mp.get_time()
    if t - lastHoverCheck < 0.1 then return end
    lastHoverCheck = t
    local inside = mouse_in_btn()
    if inside ~= hover then
      hover = inside
      render()
    end
  end)

  overlayBindingsOn = true
  render()
end)

mp.register_script_message("webdoma-hide-overlay", function()
  log("hide-overlay shown=" .. tostring(shown))
  hide_overlay()
end)

if cfg.enabled then
  ensure_next_binding()
end
