/* The kernel's results in docs/verification/v0.6.0/score.json (tests/test_content.py compares them). */
export const SCORE = {
  cases: 700, packets: 28000,
  old: { leaked: 50, wrongly_stopped: 21, wrong_rule: 35, refused: 369 },
  now: { leaked: 0, wrongly_stopped: 0, wrong_rule: 0, refused: 0 },
};
