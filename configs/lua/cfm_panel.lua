-- /var/lib/cfm/lua/cfm_panel.lua: hands a request on cPanel's ports to cPanel, as it is.
--
-- cfm-edge decides there (`cfm_flow panel`; edge-native/0028-panel-ports has the Lua that did), and CFM's listeners name no Lua any more. This is for a node
-- whose listeners are still those of the CFM before, for the new ones did not pass the edge's test: they name this file, and without it cPanel would answer 500. It is
-- met only with a cfm-edge from before 2027-01-03 where `cfm-panel.conf` has no `on` for the port. It goes with the release after.
ngx.var.cfm_upstream = "cfm_panel_origin"
