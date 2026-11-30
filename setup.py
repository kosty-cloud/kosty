import re

from setuptools import setup, find_packages

# Single source of truth: kosty/__init__.py (also read by pyproject.toml).
with open("kosty/__init__.py", encoding="utf-8") as fh:
    VERSION = re.search(r'__version__ = "([^"]+)"', fh.read()).group(1)

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name='kosty',
    version=VERSION,
    author='Yassir Kachri',
    author_email='yassir@kosty.cloud',
    description='AWS Cost Optimization & Security Audit CLI Tool - Identify cost waste, security vulnerabilities, and compliance issues across 32 AWS services',
    long_description=long_description,
    long_description_content_type="text/markdown",
    url='https://github.com/kosty-cloud/kosty',
    project_urls={
        'Bug Reports': 'https://github.com/kosty-cloud/kosty/issues',
        'Source': 'https://github.com/kosty-cloud/kosty',
        'Documentation': 'https://github.com/kosty-cloud/kosty/blob/main/docs/DOCUMENTATION.md',
    },
    packages=find_packages(exclude=['tests', 'tests.*']),
    classifiers=[
        'Development Status :: 5 - Production/Stable',
        'Intended Audience :: Developers',
        'Intended Audience :: System Administrators',
        'Topic :: System :: Systems Administration',
        'Topic :: Utilities',
        'License :: OSI Approved :: MIT License',
        'Programming Language :: Python :: 3',
        'Programming Language :: Python :: 3.10',
        'Programming Language :: Python :: 3.11',
        'Programming Language :: Python :: 3.12',
        'Programming Language :: Python :: 3.13',
        'Operating System :: OS Independent',
    ],
    keywords='aws cost optimization security audit cloud infrastructure compliance finops devops',
    install_requires=[
        'click>=8.0.0',
        'boto3>=1.41.2',  # bedrock ListEnforcedGuardrailsConfiguration (aws-bedrock-003)
        'PyYAML>=6.0',
    ],
    entry_points={
        'console_scripts': [
            'kosty=kosty.cli:cli',
        ],
    },
    extras_require={
        'dev': ['pytest>=7.0', 'pytest-cov>=4.0', 'pyflakes>=3.0', 'setuptools>=61', 'wheel'],
    },
    python_requires='>=3.10',
    include_package_data=True,
    zip_safe=False,
)
