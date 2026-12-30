# Tests — beaconhunt

Every test case in this repository, listed so anyone can see exactly what is verified. No test uses personal data: fixtures are synthetic or generated locally.

Run them yourself:

```bash
python3 -m unittest discover -s tests -t .
```

**66 tests total.**

## tests.test_analyze.TestGenerator

- `test_deterministic_for_seed`
- `test_different_seed_differs`
- `test_labels_cover_flows`
- `test_unknown_kind_raises`

## tests.test_analyze.TestScoringEdgeCases

- `test_clean_only_dataset_no_likely`
- `test_evidence_present`
- `test_min_events_filter`
- `test_same_dst_different_ports_split`
- `test_verdict_bands`

## tests.test_analyze.TestScoringOnGeneratedData

- `test_browsing_scores_unlikely`
- `test_components_sum_to_score`
- `test_fixed_beacon_scores_likely`
- `test_jittered_beacon_scores_suspicious_or_higher`
- `test_ntp_scores_high_but_annotated`
- `test_ranking_order`
- `test_update_check_below_min_events`

## tests.test_cli.TestCliAnalyze

- `test_analyze_file_path`
- `test_analyze_json`
- `test_analyze_stdin_text`
- `test_fail_on_exit_code`
- `test_garbage_input_friendly_error`
- `test_min_score_and_top_filters`
- `test_missing_file_friendly_error`

## tests.test_cli.TestCliGen

- `test_gen_json_shortcut`
- `test_gen_out_and_labels_files`
- `test_gen_stdout_csv`
- `test_gen_zeek_pipes_into_analyze`

## tests.test_cli.TestCliMeta

- `test_bad_flag_value_is_usage_error`
- `test_help_has_examples`
- `test_no_command_is_usage_error`
- `test_version`

## tests.test_parsers.TestCsv

- `test_alias_columns_and_split_bytes`
- `test_basic_csv`
- `test_malformed_rows_skipped_and_counted`
- `test_missing_column_is_error`
- `test_records_sorted_by_timestamp`

## tests.test_parsers.TestJsonl

- `test_bad_json_lines_skipped`
- `test_basic_jsonl`
- `test_unknown_fields_error`

## tests.test_parsers.TestParseDispatch

- `test_empty_input_error`
- `test_generated_csv_and_jsonl_roundtrip`
- `test_no_usable_records_error`
- `test_unknown_format_error`

## tests.test_parsers.TestTimestamp

- `test_epoch_number`
- `test_garbage_raises`
- `test_iso8601_offset_and_space`
- `test_iso8601_zulu`

## tests.test_parsers.TestZeek

- `test_generated_zeek_roundtrip`
- `test_zeek_unset_fields`

## tests.test_stats.TestAutocorrelation

- `test_alternating_series_negative_lag1`
- `test_constant_series_is_one`
- `test_random_series_low_autocorrelation`
- `test_too_short_series`

## tests.test_stats.TestBasicStats

- `test_cv_metronome_vs_poisson`
- `test_inter_arrival_times`
- `test_mad`
- `test_mean_median`
- `test_percentile_interpolation`
- `test_robust_cv_resists_outliers`

## tests.test_stats.TestJitterAndModal

- `test_jitter_estimate_recovers_configured_jitter`
- `test_jitter_zero_for_fixed`
- `test_modal_fraction`

## tests.test_stats.TestPhaseCoherence

- `test_invalid_period`
- `test_perfect_metronome`
- `test_segmented_handles_phase_drift`
- `test_uniform_phases_low`
