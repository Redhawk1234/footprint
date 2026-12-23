# FOOTPRINT

Username and email OSINT scanner for auditing a public digital footprint.

- Username search across hundreds of sites
- Gravatar profile and linked accounts for an email
- Breach lookup (Have I Been Pwned API key required)
- Live results, category filter, HTML, CSV and JSON reports

## Install

    pip install -r requirements.txt

## Use

    python footprint.py -u yourname --html
    python footprint.py -e you@example.com -u yourname --csv --json
    python footprint.py -u yourname --category coding

## Notes

A matching username does not prove it is the same person. Verify results by hand.
Dating and adult sites are off unless you pass `--sensitive`.
Use on your own accounts or with permission.

## Credits

Site data from [WhatsMyName](https://github.com/WebBreacher/WhatsMyName) (CC BY-SA 4.0),
downloaded at run time. Inspired by Blackbird.
