from setuptools import find_packages, setup

setup(
    name="daily-automations",
    version="1.0.1",
    package_dir={"": "src"},
    packages=find_packages(where="src"),
    python_requires=">=3.9",
    entry_points={
        "console_scripts": [
            "r1-radar=daily_automations.r1_radar.runner:main",
            "r2-mastery=daily_automations.r2_mastery.runner:main",
        ]
    },
)
