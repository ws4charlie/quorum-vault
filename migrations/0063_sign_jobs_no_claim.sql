-- VB3b (Z2, fail-closed): the signing gateway's structured mark that it refused a job without reserving its digest, so it claimed nothing for it in
-- the zone. The core releases the outputs a refused Bitcoin replacement reserved only when every job of it is rejected with this mark; an older gateway
-- (which never sets it), a cosigner's refusal, a failure or a reworded reason leaves it false, and the outputs stay reserved for the owner.
ALTER TABLE sign_jobs ADD COLUMN no_claim boolean NOT NULL DEFAULT false;
