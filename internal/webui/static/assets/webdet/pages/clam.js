// ClamAV page: upload scanning findings (tiles, per-day chart, aggregates,
// infections table) + scanner health / coverage and signature excludes.
import "../../shared/constants.js";
import "../../shared/auth-context.js";
import "../../shared/auth-mode.js";
import "../../shared/api-client.js";
import "../../shared/controller-bootstrap.js";
import "../../shared/ui-scope.js";
import "../../shared/chart-theme.js";
import { createWebdetApp } from "../core.js";
import { firewallMixin } from "../feature-firewall.js";
import { clamMixin } from "../feature-clam.js";

createWebdetApp({
  pageMode: "clam",
  sections: ["clam"],
  mixins: [firewallMixin, clamMixin],
  // Every refresh pages through up to 2000 history rows: no 5 s loop.
  minRefreshSec: 60,
});
