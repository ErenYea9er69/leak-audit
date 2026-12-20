# Datasets used by the Phase 4 tests

All of these are public datasets published by their authors. None is a mock made for this project and none contains
data about a private person that was not already published as a sample dataset.

| File | Source | Licence |
|---|---|---|
| chinook.sql | Chinook 1.4.5, https://github.com/lerocha/chinook-database (Luis Rocha). A music store: customers, employees, invoices, tracks. Unchanged. | LICENSE-chinook.md |
| pagila-subset.sql | Pagila, https://github.com/devrimgunduz/pagila (Devrim Gunduz). A DVD rental store. Six tables: the real DDL (nextval/uuidv7 defaults removed) and the real rows. See make-pagila-subset.py. | LICENSE-pagila.txt |
| diabetes.csv | Pima Indians diabetes dataset (NIDDK), as published in https://github.com/plotly/datasets. 768 patients' measurements. Unchanged. | LICENSE-plotly-datasets.txt |
| titanic.csv | Titanic passenger list, as published in https://github.com/datasciencedojo/datasets. 891 passengers. Unchanged. | public data; no licence file in the source |

SHA256SUMS pins the files; the tests refuse to run on a file whose hash differs.
