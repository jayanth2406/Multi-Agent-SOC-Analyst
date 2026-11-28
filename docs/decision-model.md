# Local SOC decision model fine-tuning

The decision model fine-tunes a pinned MiniLM-L3 encoder with structured signal inputs and three classification heads for alert disposition likelihood, category, and severity. Inputs include alert text and normalized metadata, authentication and network counts, endpoint detections, reputation availability and score, and ATT&CK candidate count. The first pass uses alert inputs. The evidence-aware pass adds signals available after the correlation and intelligence stages.

## GPU environment

From the repository root, install the runtime and training requirements in a Python 3.12 environment. Choose a PyTorch build that supports your GPU. A CUDA example for Windows and Linux:

```powershell
uv pip install --python .venv/Scripts/python.exe -r requirements-training.txt
uv pip install --python .venv/Scripts/python.exe --index-url https://download.pytorch.org/whl/cu128 torch==2.9.1
.venv/Scripts/python.exe -c "import torch; print(torch.__version__, torch.cuda.is_available())"
```

Windows also supports the DirectML option. Use a separate environment for it because the DirectML package pins its PyTorch version.

```powershell
uv venv --python 3.12 locals/directml
uv pip install --python locals/directml/Scripts/python.exe -r requirements-training.txt "torch-directml==0.2.5.dev240914"
locals/directml/Scripts/python.exe -m scripts.train_decision_model --device directml
```

The verified run used DirectML on the RTX 4060 and saved its model under `locals/models/system1-neural`. [DirectML setup](https://learn.microsoft.com/en-us/windows/ai/directml/pytorch-windows) · [Evaluation](../benchmarks/system1_gpu_results.json)

For CUDA from the main environment:

```powershell
.venv/Scripts/python.exe -m scripts.train_decision_model --device cuda
```

The first run fetches the pinned [MiniLM-L3 encoder](https://huggingface.co/sentence-transformers/paraphrase-MiniLM-L3-v2) from Hugging Face. Use `--base` with a matching local snapshot for an offline run. In Colab, upload a copy of this repository, choose a GPU runtime, install `requirements-training.txt`, and run `python -m scripts.train_decision_model --device cuda` from the copy. The output directory contains the tokenizer, encoder and head weights, metadata, and evaluation results.

## Data and evaluation

`python -m scripts.prepare_datasets` exports the grouped splits under `locals/data/grouped`. The split pools the original synthetic alerts and reserves complete description families for validation and test. Dataset answers are excluded from the runtime feature encoder. The training job selects its checkpoint and calibrates classification confidence with validation data before scoring the test families.

The original corpus has alert labels and no paired incident telemetry. The enriched training views use explicitly synthetic evidence coverage derived from alert observations and seeded noise. Those views exercise the feature path. Their scores measure synthetic scenarios. The [demo cases](../data/demo_cases.json) exercise evidence retrieval from SQLite independently.

The motivation for training a small classifier is quicker triage with confidence-based routing. Evaluate whether to keep it active by comparing held-out macro-F1, true-positive recall, and accepted coverage with the rules baseline. The model assessment appears in the report for analyst review. The report's containment policy uses stored evidence and review approval.

## Use the fitted model

```powershell
$env:TRIAGE_MODE = 'system1'
$env:SYSTEM1_ARCHITECTURE = 'neural'
$env:SYSTEM1_NEURAL_MODEL_PATH = 'locals/models/system1-neural'
$env:SYSTEM1_DEVICE = 'cpu'
.venv/Scripts/python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Use a Python environment with the training dependencies and a compatible PyTorch installation for inference. Set `TRIAGE_MODE=hybrid` to add the Codex stages. For a statistical baseline artifact, run `python -m scripts.prepare_datasets --statistical-model locals/models/system1-statistical.joblib`.
