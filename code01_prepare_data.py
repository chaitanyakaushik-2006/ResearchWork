from pathlib import Path
from zipfile import ZipFile
import hashlib
import json
import pandas as pd

FOLDER = Path(__file__).resolve().parent
INPUT = FOLDER / 'input'
TABLES = FOLDER / 'tables'
TABLES.mkdir(exist_ok=True)


def save(table, name):
    """Save a table that can be opened in Excel or a text editor."""
    table.to_csv(TABLES / (name + '.csv'), index=False, encoding='utf-8-sig')


def read_csv(name):
    """Read one CSV inside the ZIP. Keep IDs and empty cells as text."""
    with archive.open(prefix + name) as file:
        return pd.read_csv(file, dtype=str, keep_default_na=False, encoding='utf-8-sig')


archive_path = INPUT / 'windows_apt_data.zip'
if not archive_path.exists():
    raise SystemExit('Put windows_apt_data.zip inside the input folder, then try again.')
archive = ZipFile(archive_path)
prefix = next(n for n in archive.namelist() if n.endswith('checksums.sha256'))
prefix = prefix.removesuffix('checksums.sha256')
checks = []
for line in archive.read(prefix + 'checksums.sha256').decode('utf-8-sig').splitlines():
    expected, name = line.split(maxsplit=1)
    name = name.strip().lstrip('*')
    actual = hashlib.sha256(archive.read(prefix + name)).hexdigest()
    checks.append({'file': name, 'expected_sha256': expected.lower(),
                   'actual_sha256': actual, 'matches': actual == expected.lower()})
checks = pd.DataFrame(checks)
save(checks, 'file_checksums')
if not checks['matches'].all():
    raise SystemExit('A source fingerprint differs. See tables/file_checksums.csv.')

period_files = []
for name in archive.namelist():
    short_name = name.removeprefix(prefix)
    if name.startswith(prefix) and '/' not in short_name and short_name.endswith('.csv'):
        if short_name not in ['combined.csv', 'scenario_manifest.csv', 'validation_summary.csv']:
            period_files.append(short_name)
frames, file_info, column_info = [], [], []
for name in sorted(period_files):
    table = read_csv(name)
    file_info.append({'source_file': name, 'rows': len(table), 'columns': len(table.columns)})
    column_info.extend({'source_file': name, 'column': c} for c in table.columns)
    table['source_file'] = name
    table['row_index'] = table.index.astype(str)  
    frames.append(table)
    print('Read', name, ':', len(table), 'rows', flush=True)
logs = pd.concat(frames, ignore_index=True).fillna('')
del frames, table
source_columns = [c for c in logs.columns if c not in ['source_file', 'row_index']]
save(pd.DataFrame(file_info), 'input_files')
save(pd.DataFrame(column_info), 'columns_by_file')
missing = []
for column in source_columns:
    count = int(logs[column].str.strip().eq('').sum())
    missing.append({'column': column, 'missing_rows': count,
                    'missing_percent': 100 * count / len(logs)})
save(pd.DataFrame(missing), 'field_completeness')

combined = read_csv('combined.csv')
keys = ['_index', '_id']
if logs[keys].eq('').any().any() or combined[keys].eq('').any().any():
    raise SystemExit('An alert identity is missing. Check the input before continuing.')
export_checks = []
for name, table in [('period_exports', logs), ('combined_export', combined)]:
    duplicates = table.duplicated(keys)
    groups = table.loc[table.duplicated(keys, keep=False), keys].drop_duplicates()
    export_checks.append({'export': name, 'raw_rows': len(table),
        'distinct_alert_identities': len(table.drop_duplicates(keys)),
        'extra_duplicate_key_rows': int(duplicates.sum()), 'duplicate_key_groups': len(groups)})
    positions = table[keys].copy()
    positions['export_row'] = positions.index
    save(positions.loc[table.duplicated(keys, keep=False)], name + '_duplicate_keys')
save(pd.DataFrame(export_checks), 'export_checks')

period_counts = logs.groupby(keys).size().reset_index(name='period_rows')
combined_counts = combined.groupby(keys).size().reset_index(name='combined_rows')
multiplicity = period_counts.merge(combined_counts, on=keys, how='outer').fillna(0)
mismatches = multiplicity[multiplicity['period_rows'].ne(multiplicity['combined_rows'])]
save(mismatches, 'export_identity_count_differences')

left = logs.drop_duplicates(keys).set_index(keys).sort_index()
right = combined.drop_duplicates(keys).set_index(keys).sort_index()
common = left.index.intersection(right.index)
fields = sorted(set(source_columns + list(combined.columns)) - set(keys))
different_rows = pd.Series(False, index=common)
differences = []
for column in fields:
    a = left[column].reindex(common) if column in left else pd.Series('', index=common)
    b = right[column].reindex(common) if column in right else pd.Series('', index=common)
    different = a.ne(b)
    different_rows = different_rows | different
    differences.append({'field': column, 'different_rows': int(different.sum())})
save(pd.DataFrame(differences), 'combined_field_comparison')
del left, right, combined
if not mismatches.empty:
    raise SystemExit('Export identity counts differ. See export_identity_count_differences.csv.')

names = {
    '_index': 'index', '_id': 'alert_id', '_source.agent.name': 'agent',
    '_source.@timestamp': 'display_time',
    '_source.data.win.system.systemTime': 'system_time',
    '_source.data.win.system.computer': 'host',
    '_source.data.win.system.providerName': 'provider',
    '_source.data.win.system.channel': 'channel',
    '_source.data.win.system.eventID': 'event_id',
    '_source.data.win.system.eventRecordID': 'record_id',
    '_source.data.win.eventdata.image': 'image',
    '_source.data.win.eventdata.processName': 'process_name',
    '_source.data.win.eventdata.commandLine': 'command',
    '_source.data.win.eventdata.processGuid': 'guid',
    '_source.data.win.eventdata.parentProcessGuid': 'parent_guid',
    '_source.rule.mitre.id': 'technique', '_source.rule.mitre.tactic': 'tactic',
    '_source.data.win.system.message': 'message',
}
logs = logs.drop_duplicates(keys).reindex(columns=list(names) + ['source_file', 'row_index'], fill_value='')
logs = logs.rename(columns=names)
for column in logs.columns:
    logs[column] = logs[column].str.strip()

mapping = read_csv('scenario_mapping_supplement/log_to_scenario_mapping.csv')
mapping = mapping.rename(columns={'Source_CSV': 'source_file', 'Row_Index': 'row_index',
    'Scenario_ID': 'profile_id', 'Scenario_Name': 'profile_name', 'Attribution_Strength': 'mapping_strength'})
logs = logs.merge(mapping, on=['source_file', 'row_index'], how='outer',
                  validate='one_to_one', indicator=True)
mapping_checks = [{'check': 'Rows without an exact source and position match',
                   'failures': int(logs['_merge'].ne('both').sum())}]
for a, b in [('display_time', 'Timestamp'), ('agent', 'Agent_Name'), ('technique', 'MITRE_Technique')]:
    mapping_checks.append({'check': a + ' differs from mapping',
        'failures': int(logs[a].fillna('').ne(logs[b].fillna('').str.strip()).sum())})
save(pd.DataFrame(mapping_checks), 'mapping_checks')
if any(item['failures'] for item in mapping_checks):
    raise SystemExit('Mapping evidence differs. See tables/mapping_checks.csv.')
save(logs['mapping_strength'].value_counts().rename_axis('mapping_strength')
     .reset_index(name='alert_rows'), 'mapping_categories')

windows = logs[logs['provider'].ne('') & logs['channel'].ne('') & logs['event_id'].ne('')
               & logs['agent'].ne('Maryam')].copy()
windows['host'] = windows['host'].str.upper()
has_zone = windows['system_time'].str.contains(r'(?:Z|[+-]\d{2}:\d{2})$', regex=True)
windows['time'] = pd.to_datetime(windows['system_time'].where(has_zone),
                                format='ISO8601', utc=True, errors='coerce')
windows['event_key'] = windows['provider'] + ' | ' + windows['channel'] + ' | ' + windows['event_id']
windows['event'] = windows['provider'].replace({'Microsoft-Windows-Sysmon': 'Sysmon',
    'Microsoft-Windows-Security-Auditing': 'Security'}) + ' ' + windows['event_id']
windows['program'] = windows['image'].where(windows['image'].ne(''), windows['process_name'])
windows['program'] = windows['program'].str.replace('\\', '/', regex=False)
windows['program'] = windows['program'].str.rsplit('/', n=1).str[-1]
windows['program'] = windows['program'].str.lower()
windows['program'] = windows['program'].replace({'-': '', 'n/a': '', '(null)': ''})
windows['guid'] = windows['guid'].str.lower()
windows['parent_guid'] = windows['parent_guid'].str.lower()
windows['has_command'] = windows['command'].ne('')

def describe_command(row):
    text, program = row['command'].lower(), row['program']
    words = text.replace('"', '').split()
    if not text:
        return 'No command field'
    if program in ['powershell.exe', 'pwsh.exe'] and ('-enc' in words or '-encodedcommand' in words):
        return 'Encoded PowerShell option'
    account_words = ['user', 'group', 'localgroup', 'accounts']
    net_account_command = program in ['net.exe', 'net1.exe'] and any(w in words for w in account_words)
    if net_account_command or program in ['whoami.exe', 'cmdkey.exe']:
        return 'Identity/account command syntax'
    registry_phrases = ['reg add', 'reg.exe add', 'reg delete', 'reg.exe delete',
                        'reg import', 'reg.exe import']
    if any(phrase in text for phrase in registry_phrases):
        return 'Registry change syntax'
    if program == 'sc.exe' and ('create' in words or 'config' in words):
        return 'Service configuration syntax'
    if program == 'csc.exe':
        return 'C# compiler invocation'
    if program == 'netsh.exe' and 'firewall' in text:
        return 'Firewall configuration syntax'
    if program == 'cmd.exe':
        return 'Command-shell invocation'
    if program in ['schtasks.exe', 'at.exe']:
        return 'Scheduled-task utility'
    if program in ['curl.exe', 'bitsadmin.exe', 'certutil.exe', 'desktopimgdownldr.exe']:
        return 'Transfer-capable utility'
    if program in ['powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe']:
        return 'Script/interpreter invocation'
    return 'Other command syntax'

windows['command_description'] = windows.apply(describe_command, axis=1)
event_identity = ['host', 'provider', 'channel', 'event_id', 'record_id', 'system_time']
complete = windows[event_identity].ne('').all(axis=1)
repeats = complete & windows.duplicated(event_identity)
save(windows.loc[complete & windows.duplicated(event_identity, keep=False),
     ['source_file', 'row_index', 'alert_id'] + event_identity], 'repeated_underlying_events')
save(windows.groupby('agent').agg(windows_rows=('alert_id', 'size'),
     valid_utc_rows=('time', 'count'), missing_host_rows=('host', lambda x: x.eq('').sum()))
     .reset_index(), 'timestamp_and_host_coverage')
keep = ['index', 'alert_id', 'source_file', 'row_index', 'agent', 'host', 'system_time',
    'time', 'provider', 'channel', 'event_id', 'event_key', 'event', 'record_id', 'program',
    'guid', 'parent_guid', 'technique', 'tactic', 'profile_id', 'profile_name',
    'mapping_strength', 'has_command', 'command_description']
save(windows[keep], 'prepared_windows')
manifest = read_csv('scenario_manifest.csv')[['Scenrario_ID', 'Scenario_Name']]
save(manifest.rename(columns={'Scenrario_ID': 'profile_id', 'Scenario_Name': 'profile_name'}), 'profile_manifest')
errors = windows[windows['provider'].eq('Microsoft-Windows-Sysmon') & windows['event_id'].eq('255')]
summary = {'archive_sha256': hashlib.sha256(archive_path.read_bytes()).hexdigest(),
    'period_files': len(period_files), 'source_columns': len(source_columns),
    'fingerprints_passed': int(checks['matches'].sum()), 'exports': export_checks,
    'identity_count_mismatches': len(mismatches), 'common_distinct_identities': len(common),
    'fields_with_differences': sum(item['different_rows'] > 0 for item in differences),
    'identities_with_any_field_difference': int(different_rows.sum()),
    'mapping_failures': sum(item['failures'] for item in mapping_checks),
    'windows_alerts': len(windows), 'invalid_utc_for_timelines': int(windows['time'].isna().sum()),
    'missing_windows_host': int(windows['host'].eq('').sum()),
    'extra_underlying_event_alerts': int(repeats.sum()),
    'incomplete_underlying_event_keys': int((~complete).sum()),
    'sysmon_error_alerts': len(errors),
    'queue_drop_reports': int(errors['message'].str.contains('Events dropped', case=False, regex=False).sum()),
    'first_utc': str(windows['time'].min()), 'last_utc': str(windows['time'].max())}
(FOLDER / 'data_checks.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
archive.close()
print('Step 1 complete:', len(windows), 'Windows alerts. See tables/ and data_checks.json.')
