-- Minimal snort.lua for detector; adjust HOME_NET and rule path as needed
HOME_NET = 'any'

-- Path to rules (this file expects rules to be placed under /var/log/snort/rules)
RULE_PATH = '/var/log/snort/rules'

ips = {
    -- point to a single aggregated rules file, the controller can write this
    rules = [[/var/log/snort/rules/snort.rules]],
}

-- Simple logging configuration
logging = { }

-- you can add more configuration here or import the Snort default lua
return true
