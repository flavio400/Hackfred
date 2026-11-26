import { describe, expect, test, beforeEach } from "bun:test";
import { scheduleCommit, cancelCommit, undoCommit, hasPending, flushCommits, __resetDelayedCommitForTests } from "../src/lib/delayedCommit";

describe("delayedCommit", () => {
  beforeEach(() => __resetDelayedCommitForTests());

  test("commit after delay", async () => {
    let called = false;
    scheduleCommit("a", () => { called = true; }, 20);
    expect(hasPending("a")).toBe(true);
    await new Promise((r) => setTimeout(r, 40));
    expect(called).toBe(true);
    expect(hasPending("a")).toBe(false);
  });

  test("undo cancels", async () => {
    let called = false;
    scheduleCommit("b", () => { called = true; }, 50);
    expect(undoCommit("b")).toBe(true);
    await new Promise((r) => setTimeout(r, 70));
    expect(called).toBe(false);
  });

  test("flush runs immediately", async () => {
    let called = false;
    scheduleCommit("c", () => { called = true; }, 10000);
    await flushCommits();
    expect(called).toBe(true);
    expect(hasPending("c")).toBe(false);
  });

  test("cancelCommit", () => {
    scheduleCommit("d", () => {}, 10000);
    expect(cancelCommit("d")).toBe(true);
    expect(cancelCommit("d")).toBe(false);
  });
});