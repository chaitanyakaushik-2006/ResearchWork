from pathlib import Path
import json
import pandas as pd

FOLDER = Path(__file__).resolve().parent
TABLES = FOLDER / 'tables'
STRONGER_CATEGORIES = ['UNIQUE-MATCH', 'NARROWED']
MIN_ALERTS = 100
MIN_EVENT_TYPES = 3


def save(table, name):
    table.to_csv(TABLES / (name + '.csv'), index=False, encoding='utf-8-sig')


if not (TABLES / 'prepared_windows.csv').exists():
    raise SystemExit('Run step 1 first to prepare the Windows records.')
windows = pd.read_csv(TABLES / 'prepared_windows.csv', dtype=str, keep_default_na=False)
manifest = pd.read_csv(TABLES / 'profile_manifest.csv', dtype=str, keep_default_na=False)
stronger = windows[windows['mapping_strength'].isin(STRONGER_CATEGORIES)]

coverage = manifest.copy()
all_counts = windows['profile_id'].value_counts()
stronger_counts = stronger['profile_id'].value_counts()
unique_rows = windows[windows['mapping_strength'].eq('UNIQUE-MATCH')]
unique_counts = unique_rows['profile_id'].value_counts()
type_counts = stronger.groupby('profile_id')['event_key'].nunique()
coverage['all_assigned_alerts'] = coverage['profile_id'].map(all_counts).fillna(0).astype(int)
coverage['stronger_category_alerts'] = coverage['profile_id'].map(stronger_counts).fillna(0).astype(int)
coverage['unique_match_alerts'] = coverage['profile_id'].map(unique_counts).fillna(0).astype(int)
coverage['event_types'] = coverage['profile_id'].map(type_counts).fillna(0).astype(int)
enough_alerts = coverage['stronger_category_alerts'].ge(MIN_ALERTS)
enough_types = coverage['event_types'].ge(MIN_EVENT_TYPES)
coverage['selected'] = enough_alerts & enough_types
save(coverage, 'profile_group_coverage')
group_ids = coverage.loc[coverage['selected'], 'profile_id'].tolist()
selected = stronger[stronger['profile_id'].isin(group_ids)]
if selected.empty:
    raise SystemExit('No profile groups meet both coverage rules.')

event_columns = ['profile_id', 'profile_name', 'event_key', 'event']
events = selected.groupby(event_columns).size().reset_index(name='alert_rows')
events['group_total'] = events['profile_id'].map(selected['profile_id'].value_counts())
events['percent_of_group'] = 100 * events['alert_rows'] / events['group_total']
save(events.sort_values(['profile_id', 'alert_rows'], ascending=[True, False]), 'profile_group_event_counts')

periods = windows.groupby(['source_file', 'event_key', 'event']).size().reset_index(name='alert_rows')
periods['period_total'] = periods['source_file'].map(windows['source_file'].value_counts())
periods['percent_of_period'] = 100 * periods['alert_rows'] / periods['period_total']
save(periods, 'period_event_counts')
save(windows.groupby('source_file').size().reset_index(name='windows_alerts'), 'period_summary')
save(windows.groupby(['event_key', 'event']).size().reset_index(name='alert_rows')
     .sort_values('alert_rows', ascending=False), 'all_windows_event_counts')

activity = selected[selected['program'].ne('')]
programs = activity.groupby(['profile_id', 'profile_name', 'program']).size().reset_index(name='alert_rows')
save(programs.sort_values(['profile_id', 'alert_rows'], ascending=[True, False]), 'profile_group_program_activity')
save(activity.groupby('program').agg(profile_groups=('profile_id', 'nunique'),
     alert_rows=('alert_id', 'size')).reset_index()
     .sort_values(['profile_groups', 'alert_rows'], ascending=False), 'recurring_program_names')

starts = windows[windows['provider'].eq('Microsoft-Windows-Sysmon') & windows['event_id'].eq('1')]
selected_starts = selected[selected['provider'].eq('Microsoft-Windows-Sysmon') & selected['event_id'].eq('1')]
save(selected_starts.groupby(['profile_id', 'profile_name', 'program', 'command_description'])
     .size().reset_index(name='process_start_alerts'), 'profile_group_processes_and_commands')
save(starts.groupby('program').size().reset_index(name='process_start_alerts')
     .sort_values('process_start_alerts', ascending=False), 'all_process_programs')
save(starts.groupby('command_description').size().reset_index(name='process_start_alerts')
     .sort_values('process_start_alerts', ascending=False), 'all_process_command_descriptions')

summary = coverage[coverage['selected']].copy()
summary['computers'] = summary['profile_id'].map(selected.groupby('profile_id')['host'].nunique())
summary['periods'] = summary['profile_id'].map(selected.groupby('profile_id')['source_file'].nunique())
program_counts = activity['profile_id'].value_counts()
start_counts = selected_starts['profile_id'].value_counts()
with_commands = selected_starts[selected_starts['has_command'].eq('True')]
command_counts = with_commands['profile_id'].value_counts()
summary['alerts_naming_program'] = summary['profile_id'].map(program_counts).fillna(0).astype(int)
summary['process_start_alerts'] = summary['profile_id'].map(start_counts).fillna(0).astype(int)
summary['starts_with_command'] = summary['profile_id'].map(command_counts).fillna(0).astype(int)
save(summary, 'selected_profile_groups')
save(selected_starts, 'selected_process_evidence')
result = {'stronger_mapping_categories': STRONGER_CATEGORIES,
    'minimum_alerts': MIN_ALERTS, 'minimum_event_types': MIN_EVENT_TYPES,
    'stronger_category_windows_alerts': len(stronger),
    'stronger_category_profile_groups': int(stronger['profile_id'].nunique()),
    'selected_profile_groups': summary.to_dict('records'), 'selected_alerts': len(selected),
    'selected_alerts_naming_program': len(activity),
    'all_process_start_alerts': len(starts), 'selected_process_start_alerts': len(selected_starts)}
(FOLDER / 'group_results.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
print('Step 2 complete:', len(group_ids), 'profile groups with', len(selected), 'alerts.')
