CREATE VIEW migration_swtele_tables AS
 SELECT 'swtele:'||m.batch AS collection_id,d.device_key,m.arp AS source FROM hist_member m JOIN migration_swtele_devices d ON d.model_id=m.device
 UNION ALL SELECT 'swtele:'||m.batch,d.device_key,m.fdb FROM hist_member m JOIN migration_swtele_devices d ON d.model_id=m.device;
CREATE VIEW v1_swtele_addresses AS
 SELECT m.collection_id,m.device_key,t.dimension,t.coverage,t.sampled,a.ip,a.mac,a.port,a.vlan,a.vrf,a.kind,a.remote,a.incomplete
 FROM hist_address a JOIN hist_table t ON t.id=a.source JOIN migration_swtele_tables m ON m.source=t.id;
