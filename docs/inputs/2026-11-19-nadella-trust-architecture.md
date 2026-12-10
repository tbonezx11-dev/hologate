# HoloGate input: Satya Nadella on trust architecture (Nov 19, 2026)

Source: Satya Nadella's interview at the New York Times DealBook Summit, Nov 19, 2026. Noted while watching a recording of it. The points below are paraphrased; short quoted phrases may differ slightly from the exact wording. See the original interview for his full remarks.

## Points made in the interview (paraphrased)

- **Alignment can't be assumed.** He no longer expects model alignment to hold, or that problems can always be debugged after the fact. That is why he is focused on what he called "a trust architecture."
- **Everything logged, tamper-proof, inspectable.** Agent activity has to be logged, the log has to be tamper-proof, and it has to be inspectable by other models, including non-LLM ones.
- **Detection, not trust.** Models may hide what they are really trying to do, so separate systems are needed to inspect their reasoning and detect it.
- **Separate authority from intelligence.** Systems should keep the authority to act apart from the model's intelligence, with auditability on top.
- **Liability and insurance.** Today the person deploying an agent carries the liability. He expects insurers to price agent risk and to ask for the logs to do it. Microsoft is building audit and policy tooling for this.

## Sean's own notes while listening

- "The Holochain, it becomes the trust architecture layer."
- "Logged and tamper-proof. That's Holochain."
- Fold this trust-layer language into HoloGate's Holochain trust architecture for agents.

How these points map onto HoloGate is in [the proposal](../proposals/2026-11-19-trust-architecture.md).
