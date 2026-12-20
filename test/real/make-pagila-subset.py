#!/usr/bin/env python3
"""Makes data/pagila-subset.sql from the two upstream files. Run: make-pagila-subset.py pagila-schema.sql pagila-data.sql
Upstream (devrimgunduz/pagila, master): pagila-schema.sql and pagila-data.sql. Their hashes are in SHA256SUMS."""
import re, sys
schema = open(sys.argv[1], encoding="utf-8").read()
data = open(sys.argv[2], encoding="utf-8").read()
tables = ["country", "city", "address", "store", "customer", "staff"]
out = [
    "-- Subset of Pagila (https://github.com/devrimgunduz/pagila, PostgreSQL License): the real DDL and real rows of six tables.",
    "-- DDL: copied from pagila-schema.sql with the nextval()/uuidv7() defaults removed (the data carries the ids; uuidv7 needs PostgreSQL 18).",
    "-- Rows: copied unchanged from pagila-data.sql. Made by test/real/make-pagila-subset.py from the two files pinned in SHA256SUMS.",
    "",
]
for t in tables:
    body = re.search(r"CREATE TABLE public\.%s \(\n(.*?)\n\);" % t, schema, re.S).group(1)
    body = re.sub(r" DEFAULT nextval\('[^']*'::regclass\)", "", body)
    body = re.sub(r" DEFAULT uuidv7\(\)", "", body)
    out.append("CREATE TABLE public.%s (\n%s\n);\n" % (t, body))
for t in tables:
    out.append(re.search(r"^COPY public\.%s \(.*?\) FROM stdin;\n.*?^\\\.\n" % t, data, re.S | re.M).group(0))
open("data/pagila-subset.sql", "w", encoding="utf-8").write("\n".join(out))
