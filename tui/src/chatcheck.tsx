import React from "react";
import { testRender } from "@opentui/react/test-utils";
import { ChatTab } from "./tabs/ChatTab";

const setup = await testRender(
  <box style={{ flexDirection: "row", width: "100%", height: "100%" }}>
    <box style={{ width: 30, backgroundColor: "#121212" }} />
    <box style={{ flexDirection: "column", flexGrow: 1, paddingLeft: 1 }}>
      <ChatTab active />
    </box>
  </box>,
  { width: 120, height: 34 },
);
await setup.flush();
await setup.mockInput.typeText("/");
await setup.flush();
await setup.flush();
console.log("=== CHAT START ===");
console.log(setup.captureCharFrame());
console.log("=== CHAT END ===");
await setup.dispose();
