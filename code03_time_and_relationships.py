from pathlib import Path
import json
import pandas as pd

FOLDER = Path(__file__).resolve().parent
TABLES = FOLDER / 'tables'
MAX_GAP_SECONDS = 300 
CASE_SECONDS = 60


def save(table, name):
    table.to_csv(TABLES / (name + '.csv'), index=False, encoding='utf-8-sig')


if not (FOLDER / 'group_results.json').exists():
    raise SystemExit('Run steps 1 and 2 first.')
result = json.loads((FOLDER / 'group_results.json').read_text(encoding='utf-8'))
categories = result['stronger_mapping_categories']
group_ids = [item['profile_id'] for item in result['selected_profile_groups']]
windows = pd.read_csv(TABLES / 'prepared_windows.csv', dtype=str, keep_default_na=False)
windows['time'] = pd.to_datetime(windows['time'], format='ISO8601', utc=True, errors='coerce')

starts = windows[windows['provider'].eq('Microsoft-Windows-Sysmon') & windows['event_id'].eq('1')].copy()
usable = starts[starts['host'].ne('') & starts['guid'].ne('')]
children = usable[usable['parent_guid'].ne('')].copy()
distinct = children.drop_duplicates(['host', 'guid', 'parent_guid'])
conflict = distinct.duplicated(['host', 'guid'], keep=False)
save(distinct.loc[conflict, ['host', 'guid', 'parent_guid', 'source_file', 'row_index']], 'conflicting_parent_keys')
relations = distinct.loc[~conflict].copy()
parents = usable.sort_values('time').drop_duplicates(['host', 'guid'])
parents = parents[['host', 'guid', 'program', 'time', 'profile_id', 'mapping_strength', 'source_file', 'row_index']]
parents = parents.rename(columns={'guid': 'parent_guid', 'program': 'parent_program',
    'time': 'parent_time', 'profile_id': 'parent_profile_id', 'mapping_strength': 'parent_mapping_strength',
    'source_file': 'parent_source_file', 'row_index': 'parent_row_index'})
links = relations.merge(parents, on=['host', 'parent_guid'], how='left', validate='many_to_one', indicator=True)
matched = links[links['_merge'].eq('both')].copy()
missing_time = matched['time'].isna() | matched['parent_time'].isna()
reversed_time = matched['parent_time'].gt(matched['time'])
observed = matched.loc[~missing_time & ~reversed_time].copy()
columns = ['host', 'program', 'parent_program', 'guid', 'parent_guid', 'time', 'parent_time',
    'profile_id', 'mapping_strength', 'parent_profile_id', 'parent_mapping_strength',
    'source_file', 'row_index', 'parent_source_file', 'parent_row_index', 'command_description']
save(observed[columns], 'parent_child_evidence')
save(observed.groupby(['parent_program', 'program']).agg(links=('guid', 'size'),
    computers=('host', 'nunique'), periods=('source_file', 'nunique')).reset_index()
    .sort_values('links', ascending=False), 'parent_child_patterns')
group_links = observed[observed['profile_id'].isin(group_ids) & observed['mapping_strength'].isin(categories)].copy()
same_label = group_links['profile_id'].eq(group_links['parent_profile_id'])
parent_is_stronger = group_links['parent_mapping_strength'].isin(categories)
group_links['both_in_same_profile_group'] = same_label & parent_is_stronger
save(group_links[columns + ['both_in_same_profile_group']], 'profile_group_parent_child_links')

timed = windows[windows['time'].notna() & windows['host'].ne('')].copy()
timed = timed.sort_values(['host', 'time', 'index', 'alert_id'])
timed['time_tied'] = timed.duplicated(['host', 'time'], keep=False)
next_columns = ['time', 'event_key', 'event', 'profile_id', 'mapping_strength',
                'index', 'alert_id', 'time_tied', 'source_file', 'row_index']
for column in next_columns:
    timed['next_' + column] = timed.groupby('host')[column].shift(-1)
timed['gap_seconds'] = (timed['next_time'] - timed['time']).dt.total_seconds()
valid = timed['gap_seconds'].gt(0) & timed['gap_seconds'].le(MAX_GAP_SECONDS)
valid = valid & ~timed['time_tied'] & timed['next_time_tied'].eq(False)
pairs = timed.loc[valid].copy()
same_group = pairs['profile_id'].isin(group_ids) & pairs['profile_id'].eq(pairs['next_profile_id'])
both_stronger = pairs['mapping_strength'].isin(categories) & pairs['next_mapping_strength'].isin(categories)
group_pairs = pairs[same_group & both_stronger]
pair_columns = ['profile_id', 'host', 'source_file', 'row_index', 'index', 'alert_id',
    'time', 'event', 'next_index', 'next_alert_id', 'next_time', 'next_event',
    'next_source_file', 'next_row_index', 'gap_seconds']
save(group_pairs[pair_columns], 'profile_group_pair_evidence')
save(group_pairs.groupby(['event_key', 'event', 'next_event_key', 'next_event'])
    .agg(pairs=('alert_id', 'size'), profile_groups=('profile_id', 'nunique'),
         computers=('host', 'nunique'), median_gap_seconds=('gap_seconds', 'median'))
    .reset_index().sort_values(['profile_groups', 'pairs'], ascending=False), 'recurring_event_pairs')
save(pairs.groupby(['event', 'next_event']).size().reset_index(name='pairs')
    .sort_values('pairs', ascending=False), 'all_windows_event_pairs')

selected_starts = starts[starts['profile_id'].isin(group_ids) & starts['mapping_strength'].isin(categories)]
candidates = selected_starts.merge(observed[['host', 'guid']].drop_duplicates(), on=['host', 'guid'])
candidates = candidates.sort_values(['time', 'index', 'alert_id'])
case_info = {'available': False}
case_columns = ['source_file', 'row_index', 'index', 'alert_id', 'host', 'time', 'event',
    'program', 'command_description', 'technique', 'tactic', 'profile_id', 'mapping_strength', 'anchor']
if not candidates.empty:
    anchor = candidates.iloc[0]
    start = anchor['time'] - pd.Timedelta(seconds=CASE_SECONDS)
    end = anchor['time'] + pd.Timedelta(seconds=CASE_SECONDS)
    case = timed[timed['host'].eq(anchor['host']) & timed['time'].between(start, end)].copy()
    case['anchor'] = case['index'].eq(anchor['index']) & case['alert_id'].eq(anchor['alert_id'])
    save(case[case_columns], 'case_timeline')
    case_info = {'available': True, 'profile_id': anchor['profile_id'],
        'profile_name': anchor['profile_name'], 'host': anchor['host'],
        'anchor_utc': str(anchor['time']), 'program': anchor['program'], 'context_rows': len(case)}
else:
    save(pd.DataFrame(columns=case_columns), 'case_timeline')

result.update({'maximum_neighbour_gap_seconds': MAX_GAP_SECONDS,
    'case_seconds_before_and_after': CASE_SECONDS, 'tied_timestamp_alerts': int(timed['time_tied'].sum()),
    'all_windows_neighbour_pairs': len(pairs), 'selected_profile_group_pairs': len(group_pairs),
    'process_starts_missing_host_or_guid': len(starts) - len(usable),
    'process_starts_missing_parent_guid': int(usable['parent_guid'].eq('').sum()),
    'extra_duplicate_child_parent_rows': len(children) - len(distinct),
    'conflicting_parent_rows': int(conflict.sum()), 'observed_parent_links': len(observed),
    'unmatched_parent_links': int(links['_merge'].eq('left_only').sum()),
    'matched_links_missing_time': int(missing_time.sum()),
    'matched_links_with_reversed_time': int(reversed_time.sum()),
    'selected_child_parent_links': len(group_links),
    'links_with_both_endpoints_in_same_profile_group': int(group_links['both_in_same_profile_group'].sum()),
    'case': case_info})
(FOLDER / 'analysis_results.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
print('Step 3 complete:', len(group_pairs), 'profile-group pairs and', len(observed), 'observed process links.')
