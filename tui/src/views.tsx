import React from "react";
import { clearDrill, openDrill } from "./lib/drill";
import { ViewFrame } from "./components/ViewFrame";
import type { TabComponent } from "./App";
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

export interface ViewDef {
  id: string;
  title: string;
  command: string;
  component: TabComponent;
}

function StatusView(props: { active: boolean }) {
  return (
    <box style={{ flexDirection: "column", flexGrow: 1, gap: 1 }}>
      <HealthTab active={props.active} />
      <SwarmTab active={props.active} />
    </box>
  );
}

export const VIEWS: ViewDef[] = [
  { id: "hunts", title: "Hunt", command: "/hunts", component: HuntTab },
  { id: "approvals", title: "Approvazioni", command: "/approvals", component: ApprovalsTab },
  { id: "chains", title: "Chain", command: "/chains", component: ChainsTab },
  { id: "events", title: "Attivita", command: "/events", component: EventsTab },
  { id: "status", title: "Stato", command: "/status", component: StatusView as TabComponent },
  { id: "dashboard", title: "Dashboard", command: "/dashboard", component: DashboardTab },
  { id: "report", title: "Report", command: "/report", component: ReportTab },
  { id: "digest", title: "Digest", command: "/digest", component: DigestTab },
  { id: "capabilities", title: "Capability", command: "/capabilities", component: CapabilityTab },
  { id: "sitemap", title: "Sitemap", command: "/sitemap", component: SitemapTab },
  { id: "ops", title: "Operazioni", command: "/ops", component: OperationsTab },
  { id: "scan", title: "Scan manuale", command: "/scan", component: ManualScanTab },
  { id: "pipeline", title: "Pipeline", command: "/pipeline", component: PipelinesTab },
  { id: "techniques", title: "Tecniche", command: "/techniques", component: TechniquesTab },
  { id: "drafts", title: "Bozze", command: "/drafts", component: DraftsTab },
  { id: "scope", title: "Scope", command: "/scope", component: ScopeTab },
  { id: "files", title: "File", command: "/files", component: FilesTab },
  { id: "identities", title: "Identita", command: "/identities", component: IdentitiesTab },
  { id: "mass", title: "MassAnalysis", command: "/mass", component: MassAnalysisTab },
];

export function viewFor(id: string): ViewDef | undefined {
  return VIEWS.find((v) => v.id === id);
}

export function viewForCommand(cmd: string): ViewDef | undefined {
  const c = cmd.toLowerCase();
  return VIEWS.find((v) => v.command.toLowerCase() === c);
}

export function openView(id: string): void {
  const v = viewFor(id);
  if (!v) return;
  const Component = v.component;
  clearDrill();
  openDrill(
    <ViewFrame key={id} command={v.command} title={v.title}>
      <Component active={true} />
    </ViewFrame>,
  );
}