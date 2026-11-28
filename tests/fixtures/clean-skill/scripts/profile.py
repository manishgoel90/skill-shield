import csv
import statistics
import sys


def main(path):
    with open(path, newline="") as fh:
        rows = list(csv.DictReader(fh))
    for col in rows[0] if rows else []:
        vals = [r[col] for r in rows]
        nums = [float(v) for v in vals if v.replace(".", "", 1).isdigit()]
        print(col, len(vals), statistics.mean(nums) if nums else "-")


if __name__ == "__main__":
    main(sys.argv[1]) if len(sys.argv) > 1 else print("usage: profile.py FILE")
