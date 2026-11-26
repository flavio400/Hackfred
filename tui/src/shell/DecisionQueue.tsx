import React from "react";
import { ApprovalsTab } from "../tabs/ApprovalsTab";

export function DecisionQueue(props: { active: boolean }) {
  return <ApprovalsTab active={props.active} />;
}
