# SETUP — How this project was built (and how to reproduce it)

Everything below is the exact path used to produce this portfolio. Splunk
**was** installed and the queries **were** executed in Splunk — this is not
an offline simulation.

## Environment used

- Ubuntu 24.04 Linux sandbox, 4 vCPU, ~8 GB RAM
- Splunk Enterprise **9.2.1** (build 78803f08aabb), Linux x86_64 tarball
- BOTS v3 dataset app, pre-indexed (no separate ingest step — see below)

## Steps

### 1. Download Splunk Enterprise

```bash
curl -L -o splunk.tgz \
  "https://download.splunk.com/products/splunk/releases/9.2.1/linux/splunk-9.2.1-78803f08aabb-Linux-x86_64.tgz"
tar xzf splunk.tgz -C ~          # creates ~/splunk  (SPLUNK_HOME)
```

(Any Splunk Enterprise 7.x–9.x install works; the dataset was authored
against 7.1.7, and the pre-indexed buckets load fine in 9.2.1.)

### 2. Download and verify the BOTS v3 dataset

```bash
curl -L -o botsv3_data_set.tgz \
  "https://botsdataset.s3.amazonaws.com/botsv3/botsv3_data_set.tgz"
md5sum botsv3_data_set.tgz
# expect: d7ccca99a01cff070dff3c139cdc10eb   (published in github.com/splunk/botsv3)
```

### 3. Install the dataset as a Splunk app

The dataset ships **pre-indexed**: the tarball is a Splunk app
(`botsv3_data_set`) whose `var/lib/splunk/botsv3/` tree already contains
the index buckets, and whose `default/indexes.conf` registers the
`botsv3` index pointing at them. There is no data to ingest and no
license volume consumed.

```bash
tar xzf botsv3_data_set.tgz
cp -r botsv3_data_set ~/splunk/etc/apps/
```

### 4. First start (seed the admin account, accept the license)

```bash
export SPLUNK_HOME=~/splunk
printf '[user_info]\nUSERNAME = admin\nPASSWORD = <choose-a-password>\n' \
  > $SPLUNK_HOME/etc/system/local/user-seed.conf
$SPLUNK_HOME/bin/splunk start --accept-license --answer-yes --no-prompt
```

### 5. Verify the index

```bash
$SPLUNK_HOME/bin/splunk search \
  "index=botsv3 earliest=0 latest=now | stats count by sourcetype" \
  -auth admin:<password> -output csv
# 100 sourcetypes; 2,083,056 events in total
```

### 6. Run the portfolio queries

Interactively in Splunk Web (http://localhost:8000), or headless — the
`evidence/` CSVs in this repo were produced exactly this way:

```bash
$SPLUNK_HOME/bin/splunk search "<query from queries/queries.spl>" \
  -auth admin:<password> -output csv > evidence/<name>.csv
```

## Deliberate deviation from the official BOTS setup

The official BOTS v3 instructions also install a stack of apps and
technology add-ons (Splunk TA for Windows, AWS add-on, etc.). Those were
**intentionally not installed** here. Consequences, by design:

- Sysmon arrives as raw XML → fields are extracted in SPL with `rex`.
- CloudTrail/GuardDuty arrive as raw JSON → fields are extracted with
  `spath` inside `eval`.
- The published queries are self-contained and portable to any Splunk
  with the dataset — and they demonstrate the extraction skills a SOC
  analyst needs when an add-on is missing or a field is broken.
