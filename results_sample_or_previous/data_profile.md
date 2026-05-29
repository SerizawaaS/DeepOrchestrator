# Data Profile

CSV: `/mnt/data/dataset/Midterm_53_group.csv`

Shape: **394136 rows x 7 columns**

## Columns and types

- `Time`: float64, unique=392690, missing=0
- `Source`: object, unique=372, missing=0
- `No.`: int64, unique=394136, missing=0
- `Destination`: object, unique=308, missing=0
- `Protocol`: object, unique=16, missing=0
- `Length`: int64, unique=2044, missing=0
- `Info`: object, unique=316837, missing=0

## Inferred feature configuration

- Numeric columns: ['No.', 'Length']
- Categorical columns: ['Protocol']
- Metadata columns: ['Time', 'Source', 'Destination', 'Info']
- Label column: None

## First rows

|     Time | Source          |   No. | Destination     | Protocol   |   Length | Info                                    |
|---------:|:----------------|------:|:----------------|:-----------|---------:|:----------------------------------------|
| 0        | 192.167.8.166   |     1 | 192.167.255.255 | NBNS       |       92 | Name query NB WPAD<00>                  |
| 0.784682 | 192.167.8.166   |     2 | 192.167.255.255 | NBNS       |       92 | Name query NB WPAD<00>                  |
| 1.16906  | VMware_8a:5c:e6 |     3 | Broadcast       | ARP        |       60 | Who has 192.167.7.175? Tell 192.167.0.1 |
| 2.16795  | VMware_8a:5c:e6 |     4 | Broadcast       | ARP        |       60 | Who has 192.167.7.175? Tell 192.167.0.1 |
| 3.17009  | VMware_8a:5c:e6 |     5 | Broadcast       | ARP        |       60 | Who has 192.167.7.175? Tell 192.167.0.1 |
