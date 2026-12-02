# Small decision models: what we tried and why they were removed

Evidence note, 2026-12-02. This is a negative result. No decision model is part of the product: there is no `backend/decision`
module, no health field and no dashboard element for one. The code and the evaluation script were deleted. The raw screening
numbers are kept in `results/decision_model_screen.json`.

## What was tried

A **System-1 decision model** is a small, non-autoregressive model that reads a state and a few typed questions and answers all
of them in one forward pass, with no text generation. The idea was to use one as a fast second opinion next to the Triage agent: it
could only escalate an alert, never lower a severity, and an unreachable model would never count as "benign".

Models were run zero-shot (no training) as GGUF files on llama.cpp (build b12774, `/v1/systemone`) on a CPU-only sandbox
(4 vCPU, 8 GiB). The input was the alert's rule, description, addresses, host, user, process, observables and the asset tier from the
inventory, with no labels. The question was whether the alert is evidence of real malicious or unauthorised activity.

Protocol for the two Liquid d1 models: thresholds chosen on the 202 validation alerts of the original 995-alert set, the 196 test
alerts scored once. The baseline was the Triage agent v1 on the same split (threat precision 0.955, recall 0.915). The other models
were screened on the first 24-40 validation alerts only, so their AUC has a standard error of about 0.09 to 0.12 and the screen
detects only gross separation.

## Results

AUC for "real threat vs not"; 0.5 is chance.

| Model | n | AUC validation | AUC test | Latency per alert (CPU) |
| --- | --- | --- | --- | --- |
| Liquid d1-2B (Q8_0) | 202 | 0.504 | 0.412 | about 1.3 s |
| Liquid d1-3B (Q4_K_M) | 202 | 0.517 | 0.408 | 1.4 s |
| Kev-4B (Q4_K_M) | 40 | 0.518 | not run | 17.8 s |
| StandardOne-8B (Q4_K_M) | 40 | 0.482 | not run | 20.2 s |
| Clef-Flash 9B (Q4_K_M) | 24 | 0.508 | not run | 37.9 s |
| Tev1-4B-experimental, pplx-decider-flash | | not supported by `/v1/systemone` in this build | | |

What the d1 models would have added to Triage v1 on the test split:

- Of the 10 threats Triage v1 missed, they caught 0.
- Used as a filter, d1-2B would have wrongly dismissed 3 real threats and removed 0 false escalations.
- Used alone at the recall-0.95 threshold, precision was 0.57-0.58, about the share of threats in the set (60%).
- The one real signal was category choice on real threats: 0.87 accuracy for d1-2B (0.90 on validation). Triage v1 scores 1.00 there.

## Conclusion

1. At 1.9B to 9B parameters no model separated threats from benign and false-positive alerts better than chance on this alert set.
   Larger models were 14 to 30 times slower on CPU with no gain.
2. The likely cause is the data, not the model size: benign and false-positive alerts were built to look like attacks at the text
   level, and Triage v1 already uses structured fields and the asset inventory, which a zero-shot text model cannot weigh.
3. Because the models never helped, the advisory opinion, its configuration, its Docker profile and its UI were removed. The
   System-1 role is filled by the trained Triage model alone.
4. Limits of the test: one prompt, zero-shot, one constructed alert set. A tuned prompt, a fine-tuned model or a 27B model
   (Clef, OpenJev) were not tried. Fine-tuning is out of scope for this project.

Vendor claims for this model family are not independent evidence. Two published audits (Li 2026, arXiv 2610.02267; Delaunay 2026,
arXiv 2611.12521) report that the runtime's `confidence` is a rescaled top probability, that thresholds set in-sample overstate
gains, and that multi-question requests can change answers. We asked one question per request, chose thresholds on validation
only and scored the test split once.
