##! Raise notices for DNS tunnelling indicators (MITRE ATT&CK T1071.004, T1048):
##! very long query names and many unique subdomains of one domain from one client.
##!
##! Written for Zeek 9.0 using the idioms of scripts/policy/protocols/dns/*.zeek.
##! Load it from local.zeek:  @load ./detect-dns-tunneling
##! Check it before deploying:  zeek -a ./detect-dns-tunneling.zeek  (parse only)
##! Test it offline:            zeek -C -r sample.pcap local ./disable-mhr.zeek ./detect-dns-tunneling.zeek
##!
##! Tune the options for your network; resolvers and CDNs can legitimately produce long names.

@load base/frameworks/notice
@load base/frameworks/sumstats
@load base/protocols/dns

module DNSTunnel;

export {
	redef enum Notice::Type += {
		## A single DNS query name longer than long_query_threshold.
		Long_Query,
		## A client queried more than unique_subdomain_threshold unique
		## subdomains of one domain within unique_subdomain_interval.
		Many_Unique_Subdomains,
	};

	## Query length (characters) that raises Long_Query.
	option long_query_threshold = 60;

	## Unique subdomains per client and domain that raise Many_Unique_Subdomains.
	option unique_subdomain_threshold = 100.0;

	## Observation window for unique subdomains.
	option unique_subdomain_interval = 10min;

	## Domains that legitimately use long or unique names (e.g. security
	## products, CDNs). Matches the last two labels of the query.
	option ignore_domains: set[string] = {};
}

# Last two labels as the "domain". This is an approximation: it ignores the
# public suffix list, so example.co.uk is counted as co.uk.
function base_domain(query: string): string
	{
	local labels = split_string(query, /\./);
	local n = |labels|;
	if ( n < 2 )
		return query;
	return fmt("%s.%s", labels[n - 2], labels[n - 1]);
	}

event zeek_init()
	{
	local r1 = SumStats::Reducer($stream="dnstunnel.subdomains", $apply=set(SumStats::UNIQUE));
	SumStats::create(SumStats::SumStat(
	                  $name="dnstunnel-unique-subdomains",
	                  $epoch=unique_subdomain_interval,
	                  $reducers=set(r1),
	                  $threshold_val(key: SumStats::Key, result: SumStats::Result) =
	                      {
	                      return result["dnstunnel.subdomains"]$unique + 0.0;
	                      },
	                  $threshold=unique_subdomain_threshold,
	                  $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
	                      {
	                      NOTICE(Notice::Info($note=Many_Unique_Subdomains,
	                                          $msg=fmt("%s queried %d unique subdomains of %s",
	                                                   key$host, result["dnstunnel.subdomains"]$unique, key$str),
	                                          $src=key$host,
	                                          $identifier=cat(key$host, key$str)));
	                      }));
	}

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count)
	{
	if ( query == "" )
		return;

	local domain = base_domain(to_lower(query));
	if ( domain in ignore_domains )
		return;

	if ( |query| > long_query_threshold )
		NOTICE(Notice::Info($note=Long_Query,
		                    $msg=fmt("Long DNS query (%d chars): %s", |query|, query),
		                    $conn=c,
		                    $identifier=cat(c$id$orig_h, domain)));

	SumStats::observe("dnstunnel.subdomains",
	                  SumStats::Key($host=c$id$orig_h, $str=domain),
	                  SumStats::Observation($str=to_lower(query)));
	}
