-- Minimal placeholder snort.lua for development; adapt to your Snort 3 installation
-- Set daemon options, logging, and include rules path accordingly in production.

ips = {
  mode = 'inline',
}

detection = {
}
-- Point to rules directory; Snort installation may expect absolute paths
-- This is intentionally minimal; use your Snort-provided snort.lua for real runs.
