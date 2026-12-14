SET memory_limit='512MB';
SET threads=2;
SET max_temp_directory_size='256MB';
CREATE TEMP MACRO quoted_value(s) AS (chr(39)||replace(s,chr(39),repeat(chr(39),2))||chr(39));
SET VARIABLE map_sql = (
    SELECT CASE WHEN count(*) > 256 THEN error('table limit exceeded')
    ELSE coalesce(string_agg('SELECT '||quoted_value(schema_name)||' AS schema_name, '||
        quoted_value(table_name)||' AS table_name, column_name, (segment_type=''VALIDITY'') AS validity, row_group_id, block_id, block_offset, start, count, compression, additional_block_ids FROM pragma_storage_info('||
        quoted_value('evidence."'||replace(schema_name,'"','""')||'"."'||replace(table_name,'"','""')||'"')||
        ') WHERE block_id >= 0',' UNION ALL '),'SELECT 1 WHERE false') END
    FROM duckdb_tables() WHERE database_name='evidence' AND NOT internal
);
SELECT coalesce(to_json(list(s)), '[]') AS segments FROM (SELECT * FROM query(getvariable('map_sql')) LIMIT 257) s;
