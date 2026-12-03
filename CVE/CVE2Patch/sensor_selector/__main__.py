"""Consente anche: python -m sensor_selector."""
from .cli import main

if __name__ == "__main__":
    main()

#python -m sensor_selector --input "CVE2Patch/output/v5.0/initial_pool.csv" --output "CVE2Patch/output/v5.0/sensor_matrix.csv" --include-poc