"""Fixture notebooks for UNVAR-133, built at run time so no tracked file holds a credential.

`churn_notebook()` is nbformat 4 with a markdown cell, inline installs, a function, a table
output whose header names suggest sensitive data, a large printed output, a base64 image,
a widget view, widget state in the metadata, and a planted key in an output. The MARKERS
are strings that live only in outputs or widget state: none may reach a model prompt."""

from __future__ import annotations

import json
from pathlib import Path

from tests.conftest import LEAKED_DB_URL, LEAKED_KEY

STREAM_MARKER = "OUTPUT-STREAM-MARKER-4471"
TABLE_VALUE = "Zebedee Quux"  # a value in a table output's body: never shown or sent
IMAGE_B64 = "iVBORw0KGgoAAAANSUhEUgAAA" + "QUJDREVGR0hJSktMTU5PUA" * 4000
WIDGET_MARKER = "WIDGET-STATE-MARKER-9001"
OUTPUT_HOST = "warehouse.corp.internal"
MARKERS = (STREAM_MARKER, TABLE_VALUE, IMAGE_B64[:40], WIDGET_MARKER, LEAKED_KEY, OUTPUT_HOST)

TABLE_HTML = (
    '<div><table border="1" class="dataframe">\n'
    '  <thead>\n    <tr style="text-align: right;">\n      <th></th>\n'
    "      <th>customer_id</th>\n      <th>email</th>\n      <th>date_of_birth</th>\n"
    "      <th>churned</th>\n    </tr>\n  </thead>\n  <tbody>\n"
    f"    <tr>\n      <th>{TABLE_VALUE}</th>\n      <td>17</td>\n"
    "      <td>z.quux@example.org</td>\n      <td>1970-01-01</td>\n      <td>True</td>\n"
    "    </tr>\n  </tbody>\n</table>\n</div>"
)


def _lines(text: str) -> list[str]:
    return text.splitlines(keepends=True)


def _code(source: str, outputs: list[dict] | None = None, n: int = 1) -> dict:
    return {"cell_type": "code", "execution_count": n, "id": f"c{n}", "metadata": {},
            "outputs": outputs or [], "source": _lines(source)}


def churn_notebook(language: str | None = "python") -> dict:
    big = "".join(f"{STREAM_MARKER} row {i}: value {i * 7}\n" for i in range(6000))
    cells = [
        {"cell_type": "markdown", "id": "m1", "metadata": {},
         "source": _lines("# Churn report\nReads the CRM export.")},
        _code('!pip install lifelines==0.27.0\n%pip install -q "xgboost>=1.7" pandas\n'
              "import pandas as pd", n=2),
        _code("def load(path):\n    df = pd.read_csv(path)\n    if df.empty:\n"
              "        for col in df.columns:\n            print(col)\n    return df", n=3),
        _code('df = load("customers.csv")\ndf.head()', [
            {"output_type": "execute_result", "execution_count": 4, "metadata": {},
             "data": {"text/html": _lines(TABLE_HTML),
                      "text/plain": [f"   customer_id  email\n{TABLE_VALUE}  17  z@x\n"]}},
            {"output_type": "stream", "name": "stdout", "text": _lines(big)},
        ], n=4),
        _code("plot(df)", [
            {"output_type": "display_data", "metadata": {},
             "data": {"image/png": IMAGE_B64, "text/plain": ["<Figure size 640x480>"]}},
            {"output_type": "display_data", "metadata": {},
             "data": {"application/vnd.jupyter.widget-view+json": {
                 "model_id": "abc", "version_major": 2, "version_minor": 0}}},
        ], n=5),
        _code(f'DB_URL = "{LEAKED_DB_URL}"\nprint(settings)', [
            {"output_type": "stream", "name": "stdout",
             "text": [f"AWS_ACCESS_KEY_ID={LEAKED_KEY}\n",
                      f"host=http://{OUTPUT_HOST}:8080/api\n"]},
        ], n=6),
    ]
    metadata: dict = {"widgets": {"application/vnd.jupyter.widget-state+json": {
        "state": {"abc": {"model_name": "IntSliderModel", "state": {"note": WIDGET_MARKER}}},
        "version_major": 2, "version_minor": 0}}}
    if language:
        metadata["kernelspec"] = {"display_name": "Python 3", "language": language,
                                  "name": "python3"}
    return {"cells": cells, "metadata": metadata, "nbformat": 4, "nbformat_minor": 5}


V3_NOTEBOOK = {"metadata": {"name": "old"}, "nbformat": 3, "nbformat_minor": 0,
               "worksheets": [{"cells": [{"cell_type": "code", "input": "x = 1\n",
                                          "language": "python", "outputs": []}]}]}


def write_notebook(path: Path, doc: dict | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc if doc is not None else churn_notebook(), indent=1),
                    encoding="utf-8")
    return path


def notebook_repo(root: Path) -> Path:
    """A small tool folder: the churn notebook, an old notebook, a broken one, a manifest."""
    root.mkdir(parents=True, exist_ok=True)
    write_notebook(root / "analysis.ipynb")
    write_notebook(root / "old" / "legacy.ipynb", V3_NOTEBOOK)
    (root / "broken.ipynb").write_text('{"cells": [', encoding="utf-8")
    (root / "requirements.txt").write_text("pandas==2.2.0\n", encoding="utf-8")
    (root / "README.md").write_text("# Churn\n", encoding="utf-8")
    return root
