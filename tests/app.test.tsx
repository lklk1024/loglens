// @vitest-environment jsdom
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import LogLensApp from "@/app/LogLensApp";

afterEach(cleanup);

function requestsTable() {
  return document.querySelector("table.requests") as HTMLElement;
}
function requestRows() {
  return within(requestsTable()).getAllByRole("row").slice(1); // minus header
}

describe("LogLensApp", () => {
  it("shows nothing but the input until a log is given", () => {
    render(<LogLensApp />);
    expect(screen.getByLabelText("Log text")).toBeTruthy();
    expect(screen.queryByText("Findings by rule")).toBeNull();
  });

  it("analyzes the sample log: cards, burst alert, rule chips, suspicious rows", () => {
    render(<LogLensApp />);
    fireEvent.click(screen.getByText("Load sample"));
    expect(screen.getByText("Findings by rule")).toBeTruthy();
    expect(screen.getByText(/4xx burst: 203\.0\.113\.66/)).toBeTruthy();
    expect(screen.getByRole("button", { name: /SQL injection/ })).toBeTruthy();
    const rows = requestRows();
    expect(rows.length).toBeGreaterThan(0);
    // "Suspicious only" is on by default: the harmless union-rep blog post is hidden
    expect(within(requestsTable()).queryByText(/selecting-a-union-rep/)).toBeNull();
  });

  it("filters by rule when a chip is clicked, and by IP", () => {
    render(<LogLensApp />);
    fireEvent.click(screen.getByText("Load sample"));
    fireEvent.click(screen.getByRole("button", { name: /Path traversal/ }));
    expect(requestRows()).toHaveLength(1);
    fireEvent.click(screen.getByText("Clear filters"));
    fireEvent.change(screen.getByLabelText("Filter by IP"), { target: { value: "198.51.100.77" } });
    expect(requestRows()).toHaveLength(2);
  });

  it("renders attacker-controlled text as text, not HTML", () => {
    render(<LogLensApp />);
    fireEvent.change(screen.getByLabelText("Log text"), {
      target: { value: '192.0.2.1 - - [01/Dec/2026:00:00:00 +0000] "GET /<img/src=x/onerror=alert(1)> HTTP/1.1" 404 0 "-" "x"' },
    });
    expect(document.querySelector("img")).toBeNull();
    expect(within(requestsTable()).getByText(/<img\/src=x\/onerror=alert\(1\)>/)).toBeTruthy();
  });
});
