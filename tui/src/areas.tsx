import React from "react";
import type { TabComponent } from "./App";

// Lazy-ish direct imports (already bundled)
import { HuntTab } from "./tabs/HuntTab";
import { ChatTab } from "./tabs/ChatTab";
import { ChainsTab } from "./tabs/ChainsTab";
import { ApprovalsTab } from "./tabs/ApprovalsTab";
import { SwarmTab } from "./tabs/SwarmTab";
import { EventsTab } from "./tabs/EventsTab";
import { DashboardTab } from "./tabs/DashboardTab";
import { ReportTab } from "./tabs/ReportTab";
import { DigestTab } from "./tabs/DigestTab";
import { SitemapTab } from "./tabs/SitemapTab";
import { CapabilityTab } from "./tabs/CapabilityTab";
import { TechniquesTab } from "./tabs/TechniquesTab";
import { DraftsTab } from "./tabs/DraftsTab";
import { PipelinesTab } from "./tabs/PipelinesTab";
import { OperationsTab } from "./tabs/OperationsTab";
import { ManualScanTab } from "./tabs/ManualScanTab";
import { ScopeTab } from "./tabs/ScopeTab";
import { FilesTab } from "./tabs/FilesTab";
import { IdentitiesTab } from "./tabs/IdentitiesTab";
import { MassAnalysisTab } from "./tabs/MassAnalysisTab";
import { HealthTab } from "./tabs/HealthTab";

export interface Section { id: string; label: string; component: TabComponent; }

export interface AreaDef { id: string; label: string; sections: Section[]; }

export const AREAS: AreaDef[] = [
  { id: "mission", label: "Mission", sections: [
    { id: "chat", label: "Chat", component: ChatTab },
    { id: "hunt", label: "Hunt", component: HuntTab },
    { id: "approvals", label: "Approvazioni", component: ApprovalsTab },
    { id: "chain", label: "Chain", component: ChainsTab },
    { id: "activity", label: "Attività", component: EventsTab },
    { id: "swarm", label: "Sciame", component: SwarmTab },
    { id: "health", label: "Stato LLM", component: HealthTab },
  ]},
  { id: "findings", label: "Findings", sections: [
    { id: "dashboard", label: "Dashboard", component: DashboardTab },
    { id: "report", label: "Report", component: ReportTab },
    { id: "digest", label: "Digest", component: DigestTab },
    { id: "capability", label: "Capability", component: CapabilityTab },
    { id: "sitemap", label: "Sitemap", component: SitemapTab },
  ]},
  { id: "arsenal", label: "Arsenal", sections: [
    { id: "ops", label: "Operazioni", component: OperationsTab },
    { id: "scan", label: "Scan manuale", component: ManualScanTab },
    { id: "pipelines", label: "Pipeline", component: PipelinesTab },
    { id: "library", label: "Libreria", component: TechniquesTab },
    { id: "drafts", label: "Bozze", component: DraftsTab },
  ]},
  { id: "assets", label: "Assets", sections: [
    { id: "scope", label: "Scope", component: ScopeTab },
    { id: "files", label: "File", component: FilesTab },
    { id: "identities", label: "Identità", component: IdentitiesTab },
    { id: "massanalysis", label: "MassAnalysis", component: MassAnalysisTab },
  ]},
];

export const AREA_KEYS = ["mission", "findings", "arsenal", "assets"] as const;
export function areaIndex(id: string): number { return AREA_KEYS.indexOf(id as any); }
export function areaFromIndex(i: number): string { return AREA_KEYS[Math.max(0, Math.min(AREA_KEYS.length - 1, i))]; }
