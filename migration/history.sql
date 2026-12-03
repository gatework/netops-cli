INSERT INTO collections(collection_id,module,started_at,finished_at)
 SELECT 'swtele:'||batch,'swtele',strftime('%Y-%m-%dT%H:%M:%S',at/1000000000,'unixepoch')||printf('.%09dZ',at%1000000000),strftime('%Y-%m-%dT%H:%M:%S',at/1000000000,'unixepoch')||printf('.%09dZ',at%1000000000) FROM hist_batch;
INSERT INTO members(collection_id,device_key,source,failure)
 SELECT 'swtele:'||m.batch,d.device_key,'stored','' FROM hist_member m JOIN migration_swtele_devices d ON d.model_id=m.device;
INSERT INTO coverage(collection_id,device_key,dimension,status,source,observed_at)
 SELECT m.collection_id,m.device_key,t.dimension,t.coverage,'stored',
 coalesce(strftime('%Y-%m-%dT%H:%M:%S',t.sampled/1000000000,'unixepoch')||printf('.%09dZ',t.sampled%1000000000),'')
 FROM migration_swtele_tables m JOIN hist_table t ON t.id=m.source;
INSERT INTO findings(collection_id,device_key,rule,status,severity)
 SELECT 'swtele:'||r.batch,d.device_key,j.value->>'$.rule',
 CASE WHEN j.value->>'$.state'='ran' AND CAST(j.value->>'$.findings' AS INTEGER)>0 THEN 'findings' WHEN j.value->>'$.state'='ran' THEN 'passed' ELSE j.value->>'$.state' END,
 coalesce((SELECT f.value->>'$.severity' FROM json_each(CAST(r.assessment AS TEXT),'$.findings') f WHERE f.value->>'$.rule'=j.value->>'$.rule' ORDER BY CASE f.value->>'$.severity' WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'warning' THEN 2 ELSE 1 END DESC LIMIT 1),'')
 FROM hist_risk r JOIN hist_member m USING(batch,host) JOIN migration_swtele_devices d ON d.model_id=m.device JOIN json_each(CAST(r.assessment AS TEXT),'$.rules') j;
INSERT INTO locations(collection_id,device_key,subject,kind,location,observed_at)
 SELECT 'swtele:'||e.batch,d.device_key,e.ip,coalesce(nullif(json_extract(CAST(e.payload AS TEXT),'$.level'),''),'historical_endpoint'),e.port,
 strftime('%Y-%m-%dT%H:%M:%S',e.sampled/1000000000,'unixepoch')||printf('.%09dZ',e.sampled%1000000000)
 FROM hist_endpoint e JOIN hist_member m USING(batch,host) JOIN migration_swtele_devices d ON d.model_id=m.device JOIN devices v ON v.device_key=d.device_key AND v.device_id=e.device_id
 WHERE e.ip<>'' AND e.port<>'';
