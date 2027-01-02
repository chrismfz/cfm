-- /var/lib/cfm/lua/cfm_panel.lua: hands a request on cPanel's ports to cPanel, as it is.
--
-- cfm-edge decides there (`cfm_flow panel`; edge-native/0029-panel-ports has the Lua that did), and CFM's listeners name no Lua any more. This is for a node
-- whose listeners are still those of a CFM before, for the new ones did not pass the edge's test: they name this file, and without it cPanel would answer 500. It goes
-- with the release after. The listeners from before 2027-01-02 take cPanel's address from a variable, which the Lua set.
ngx.var.cfm_upstream = "cfm_panel_origin"
if ngx.var.cfm_pass == "" then ngx.var.cfm_pass = ngx.var.cfm_panel_origin end
