"use client";

export interface Reviewer {
  id: string;
  role: "analyst" | "senior_analyst";
}

/** This console has a single user. High-risk approvals are still recorded in the audit trail under this name. */
const ANALYST: Reviewer = { id: "Analyst", role: "senior_analyst" };

export function useReviewer(): [Reviewer, (r: Reviewer) => void] {
  return [ANALYST, () => {}];
}
