# Data Profile

CSV: `/mnt/data/dataset/output1.csv`

Shape: **394136 rows x 5 columns**

## Columns and types

- `Timestamp`: float64, unique=392690, missing=0
- `Source IP`: object, unique=337, missing=634
- `Destination IP`: object, unique=303, missing=634
- `Protocol`: float64, unique=3, missing=634
- `Length`: int64, unique=2044, missing=0

## Inferred feature configuration

- Numeric columns: ['Protocol', 'Length']
- Categorical columns: []
- Metadata columns: ['Timestamp', 'Source IP', 'Destination IP']
- Label column: None

## First rows

|   Timestamp | Source IP     | Destination IP   |   Protocol |   Length |
|------------:|:--------------|:-----------------|-----------:|---------:|
| 1.69689e+09 | 192.167.8.166 | 192.167.255.255  |         17 |       92 |
| 1.69689e+09 | 192.167.8.166 | 192.167.255.255  |         17 |       92 |
| 1.69689e+09 | nan           | nan              |        nan |       60 |
| 1.69689e+09 | nan           | nan              |        nan |       60 |
| 1.69689e+09 | nan           | nan              |        nan |       60 |
