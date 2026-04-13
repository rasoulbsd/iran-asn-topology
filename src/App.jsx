import { useState, useMemo, useCallback } from "react";

// ─── COMPLETE ASN DATA (from bgp.he.net/country/IR + RIPE + IPinfo) ───
// Upstream mappings based on BGP WHOIS import/export policies from RIPE DB
const UPSTREAM_MAP = {
  // TIC upstreams (international)
  49666: { up: "INTL", chain: "INTL → TIC" },
  // Direct TIC downstreams
  58224: { up: 49666, chain: "INTL → TIC → TCI" },
  12880: { up: 49666, chain: "INTL → TIC → ITC" },
  48159: { up: 49666, chain: "INTL → TIC → TIC-2" },
  197207: { up: 49666, chain: "INTL → TIC → MCI" },
  44244: { up: 49666, chain: "INTL → TIC → Irancell" },
  57218: { up: 49666, chain: "INTL → TIC → RighTel" },
  25184: { up: 49666, chain: "INTL → TIC → Afranet" },
  31549: { up: 49666, chain: "INTL → TIC → Shatel" },
  42337: { up: 49666, chain: "INTL → TIC → Respina" },
  42440: { up: 49666, chain: "INTL → TIC → RDG" },
  47188: { up: 49666, chain: "INTL → TIC → PressTV" },
  205647: { up: 49666, chain: "INTL → TIC → Pardis" },
  39200: { up: 49666, chain: "INTL → TIC → IPM" },
  // TCI downstreams
  43754: { up: 58224, chain: "INTL → TIC → TCI → Asiatech" },
  16322: { up: 58224, chain: "INTL → TIC → TCI → ParsOnline" },
  60976: { up: 58224, chain: "INTL → TIC → TCI → ParsOnline-2" },
  49100: { up: 58224, chain: "INTL → TIC → TCI → Pishgaman" },
  34918: { up: 58224, chain: "INTL → TIC → TCI → Pishgaman-2" },
  50810: { up: 58224, chain: "INTL → TIC → TCI → MobinNet" },
  47330: { up: 58224, chain: "INTL → TIC → TCI → MobinNet-2" },
  25124: { up: 58224, chain: "INTL → TIC → TCI → DATAK" },
  1756: { up: 58224, chain: "INTL → TIC → TCI → Hamyar" },
  24631: { up: 58224, chain: "INTL → TIC → TCI → Fanava" },
  41881: { up: 58224, chain: "INTL → TIC → TCI → Fanava-G" },
  44889: { up: 58224, chain: "INTL → TIC → TCI → Azma" },
  51074: { up: 12880, chain: "INTL → TIC → ITC → Mabna" },
  200370: { up: 58224, chain: "INTL → TIC → TCI → FPCC" },
  202251: { up: 58224, chain: "INTL → TIC → TCI → Padiz" },
  44400: { up: 58224, chain: "INTL → TIC → TCI → Parsian-ISP" },
  48434: { up: 12880, chain: "INTL → TIC → ITC → Tebyan" },
  39074: { up: 58224, chain: "INTL → TIC → TCI → Sepanta" },
  48359: { up: 12880, chain: "INTL → TIC → ITC → Hesabgar" },
  204650: { up: 58224, chain: "INTL → TIC → TCI → Loghman" },
  // Asiatech downstreams
  211421: { up: 43754, chain: "INTL → TIC → TCI → Asiatech → Asiatech-2" },
  41689: { up: 43754, chain: "INTL → TIC → TCI → Asiatech → Edge" },
  60077: { up: 43754, chain: "INTL → TIC → TCI → Asiatech → AsreDadeha" },
  51433: { up: 43754, chain: "INTL → TIC → TCI → Asiatech → Asiatech-3" },
  212216: { up: 43754, chain: "INTL → TIC → TCI → Asiatech → Netafraz" },
  214171: { up: 43754, chain: "INTL → TIC → TCI → Asiatech → Foojan" },
  60014: { up: 43754, chain: "INTL → TIC → TCI → Asiatech → Abramad" },
  49801: { up: 43754, chain: "INTL → TIC → TCI → Asiatech → Hezardastan" },
  // ParsOnline downstreams
  206388: { up: 16322, chain: "INTL → TIC → TCI → ParsOnline → AzinKia" },
  206495: { up: 16322, chain: "INTL → TIC → TCI → ParsOnline → AzinKia-2" },
  203684: { up: 16322, chain: "INTL → TIC → TCI → ParsOnline → ImenSanat" },
  // Respina downstreams
  204104: { up: 42337, chain: "INTL → TIC → Respina → GitiCloud" },
  208555: { up: 42337, chain: "INTL → TIC → Respina → MobinHost" },
  204544: { up: 42337, chain: "INTL → TIC → Respina → MobinHost-2" },
  51026: { up: 42337, chain: "INTL → TIC → Respina → MobinHost-3" },
  // Afranet downstreams
  48434: { up: 25184, chain: "INTL → TIC → Afranet → Tebyan" },
  30902: { up: 25184, chain: "INTL → TIC → Afranet → NedaRayaneh" },
  56632: { up: 25184, chain: "INTL → TIC → Afranet → AryanSat" },
  // Pishgaman downstreams
  3263: { up: 49100, chain: "INTL → TIC → TCI → Pishgaman → Pishgaman-3" },
  // ArvanCloud
  202468: { up: 49666, chain: "INTL → TIC → ArvanCloud" },
  205585: { up: 49666, chain: "INTL → TIC → ArvanCloud-2" },
};

// Full ASN list from bgp.he.net (sorted by adjacency count)
const ALL_ASNS = [
  {a:214145,n:"Seyed Pouria Mousavizadeh Tehrani",adj:400,r:1,t:"hosting"},
  {a:49666,n:"Telecommunication Infrastructure Company (TIC)",adj:189,r:66,t:"transit",ip:"5.22.0.0/17, 5.201.128.0/17, 37.156.0.0/16, 78.38.0.0/15, 85.133.0.0/16, 91.184.64.0/18, 109.162.128.0/17, 151.232.0.0/14, 188.0.0.0/12, 217.218.0.0/15",s:"?"},
  {a:42337,n:"Respina Networks & Beyond PJSC",adj:145,r:776,t:"dc",ip:"77.104.64.0/18, 185.8.172.0/22, 185.88.152.0/22, 37.228.0.0/16",s:"Y"},
  {a:58224,n:"Iran Telecommunication Company PJS (TCI)",adj:96,r:1292,t:"isp",ip:"2.144.0.0/12, 2.176.0.0/12, 5.56.0.0/13, 5.160.0.0/13, 5.208.0.0/12, 37.98-202.0.0/15",s:"Y"},
  {a:43754,n:"Asiatech Data Transmission company",adj:88,r:308,t:"dc",ip:"5.144.128.0/17, 37.228.128.0/17, 91.98.0.0/15, 185.105.236.0/22",s:"Y"},
  {a:49100,n:"Pishgaman Toseeh Ertebatat Co. (PJS)",adj:42,r:90,t:"dc",ip:"5.252.216.0/21, 37.191.64.0/18, 185.88.48.0/22",s:"Y"},
  {a:25184,n:"Afranet",adj:31,r:222,t:"dc",ip:"46.41.192.0/18, 78.39.192.0/18, 185.42.24.0/22",s:"Y"},
  {a:31549,n:"Aria Shatel PJSC (Shatel)",adj:30,r:172,t:"isp",ip:"2.188.0.0/14, 5.200.0.0/16, 78.38.0.0/16, 185.37.52.0/22",s:"Y"},
  {a:60976,n:"Parsan Lin Co. PJS (ParsOnline-2)",adj:29,r:148,t:"dc",ip:"185.26.32.0/22, 31.14.80.0/20",s:"Y"},
  {a:51074,n:"Mabna Telecom (GOSTARESH-E-ERTEBATAT-E MABNA)",adj:26,r:6,t:"isp",ip:"37.255.0.0/16, 185.4.104.0/22"},
  {a:24631,n:"Tose'h Fanavari Ertebabat Pasargad Arian (Fanava)",adj:25,r:202,t:"dc",ip:"46.209.0.0/16, 185.13.228.0/22",s:"Y"},
  {a:41881,n:"Fanava Group",adj:22,r:81,t:"dc",ip:"46.34.0.0/16"},
  {a:12880,n:"Iran Information Technology Company PJSC (ITC)",adj:22,r:1878,t:"isp",ip:"80.191.0.0/17, 91.108.128.0/17, 94.182.0.0/15, 185.55.224.0/22",s:"Y"},
  {a:50810,n:"Mobin Net Communication Company (MobinNet)",adj:21,r:171,t:"isp",ip:"5.238.0.0/15, 185.3.200.0/22"},
  {a:44889,n:"Farhang Azma Communications Company LTD",adj:15,r:14,t:"isp"},
  {a:211421,n:"Asiatech Data Transmission company (2nd AS)",adj:15,r:3,t:"dc"},
  {a:44400,n:"Ertebatat Sabet Parsian Co. PJS",adj:14,r:20,t:"isp"},
  {a:34918,n:"Pishgaman Toseeh Ertebatat (2nd AS)",adj:13,r:89,t:"dc"},
  {a:48159,n:"Telecommunication Infrastructure Company (TIC-2)",adj:12,r:1582,t:"transit",ip:"46.224.0.0/16, 78.39.0.0/16"},
  {a:62442,n:"Dade Samane Fanava Company (PJS)",adj:10,r:38,t:"hosting"},
  {a:200370,n:"Farzanegan Pars Communications Company PJS (FPCC)",adj:10,r:16,t:"isp"},
  {a:48434,n:"Tebyan-e-Noor Cultural-Artistic Institute",adj:9,r:40,t:"gov"},
  {a:48147,n:"Asre Pardazeshe Ettelaate Amin Institute",adj:9,r:35,t:"hosting"},
  {a:44285,n:"Sefroyek Pardaz Engineering PJSC",adj:9,r:66,t:"hosting"},
  {a:206065,n:"Tose'h Fanavari Ertebabat Pasargad Arian (Fanava-2)",adj:9,r:147,t:"dc"},
  {a:205647,n:"PARDIS FANVARI PARTAK LTD",adj:9,r:3,t:"hosting"},
  {a:213759,n:"Tose'eh Lian Yas Ertebat PJSC",adj:8,r:45,t:"isp"},
  {a:211056,n:"Amir Hosein Maaref",adj:8,r:33,t:"hosting"},
  {a:61173,n:"Green Web Samaneh Novin PJSC",adj:7,r:32,t:"hosting"},
  {a:16322,n:"Parsan Lin Co. PJS (ParsOnline)",adj:7,r:189,t:"dc",ip:"5.253.24.0/21, 31.14.80.0/20, 46.36.96.0/20, 185.12.100.0/22",s:"Y"},
  {a:47330,n:"Mobin Net Communication (2nd AS)",adj:6,r:54,t:"isp"},
  {a:43395,n:"Pooya Parto Qeshm Cooperative Company",adj:6,r:32,t:"isp"},
  {a:39074,n:"Sepanta Communication Development Co. Ltd",adj:6,r:63,t:"isp",s:"Y"},
  {a:214171,n:"Foojan Cloud Computing Co. PJS",adj:6,r:6,t:"hosting"},
  {a:21341,n:"Soroush Rasanheh Company Ltd",adj:6,r:24,t:"isp"},
  {a:204650,n:"Toloe Rayaneh Loghman Educational and Cultural Co.",adj:6,r:90,t:"hosting"},
  {a:60631,n:"Vandad Vira Hooman LLC (Pars Parva System)",adj:5,r:65,t:"hosting"},
  {a:60248,n:"Sefroyek Pardaz Engineering PJSC (2nd)",adj:5,r:14,t:"hosting"},
  {a:51431,n:"Rasaneh Avabarid Private Joint Stock Co.",adj:5,r:19,t:"hosting"},
  {a:49801,n:"Hezardastan Unit Cloud Computing PJSC",adj:5,r:10,t:"hosting"},
  {a:48551,n:"Sindad Network Technology PJSC",adj:5,r:37,t:"hosting"},
  {a:47376,n:"Web Gostaran Bandar Company (PJS)",adj:5,r:16,t:"hosting"},
  {a:44375,n:"Asmanfaraz Sepahan Company (P.J.S)",adj:5,r:5,t:"isp"},
  {a:208555,n:"Dade Pardazi Mobinhost Co LTD",adj:5,r:7,t:"hosting"},
  {a:204104,n:"Giti Secure Cloud LLC",adj:5,r:18,t:"hosting"},
  {a:201295,n:"Shabakeh Ertebatat Artak Towseeh PJSC",adj:5,r:6,t:"isp"},
  {a:62048,n:"Avini cultural and Art Institute",adj:4,r:7,t:"gov"},
  {a:60627,n:"Rayankadeh Apadana Company Ltd",adj:4,r:7,t:"hosting"},
  {a:59441,n:"NOAVARAN SHABAKEH SABZ MEHREGAN (Ltd.)",adj:4,r:80,t:"hosting"},
  {a:51889,n:"Gostaresh Pardazesh Dana Negar Co.(PJSC)",adj:4,r:5,t:"hosting"},
  {a:51235,n:"ARAAX DADEH GOSTAR info & comm Dev Co",adj:4,r:10,t:"hosting"},
  {a:50795,n:"Datis Arian Gheshm Software Company PJSC",adj:4,r:6,t:"hosting"},
  {a:49796,n:"Shaparak Electronic Card Payment Network",adj:4,r:7,t:"bank"},
  {a:43415,n:"Secure Infra of Transactional Services PJSC",adj:4,r:14,t:"bank"},
  {a:25124,n:"Datak Company LLC",adj:4,r:27,t:"isp"},
  {a:206495,n:"Gostaresh Ertebat Azin Kia Company PJSC",adj:4,r:21,t:"isp"},
  {a:206388,n:"Gostaresh Ertebat Azin Kia Company PJSC (2)",adj:4,r:28,t:"isp"},
  {a:204834,n:"Shabakieh Isfahan Co PJSC",adj:4,r:20,t:"isp"},
  {a:204203,n:"Atrin Information & Communications Tech PJS",adj:4,r:12,t:"isp"},
  {a:202468,n:"Noyan Abr Arvan Co. (ArvanCloud)",adj:4,r:55,t:"cdn"},
  {a:201999,n:"Fanavari Serverpars Argham Gostar Company",adj:4,r:8,t:"hosting"},
  {a:201691,n:"Fannavari Etelaate Samane Kavoshgar Ide",adj:4,r:7,t:"hosting"},
  {a:200554,n:"Dade Pardaz Kimia Pouyesh PJS",adj:4,r:9,t:"hosting"},
  {a:1756,n:"Shiraz Hamyar Co.",adj:4,r:87,t:"isp"},
  {a:62367,n:"Pardakht Nowin Arian PJSC",adj:3,r:3,t:"bank"},
  {a:61386,n:"Ati Sazan Farhang Tasnim Institute",adj:3,r:5,t:"gov"},
  {a:61239,n:"Naji Research & Development Co.",adj:3,r:5,t:"gov"},
  {a:60423,n:"E-Money Net Developers 24 Co.",adj:3,r:11,t:"bank"},
  {a:57574,n:"Agriculture Bank PJSC",adj:3,r:7,t:"bank"},
  {a:57457,n:"Asan Pardakht Persian Co. LTD",adj:3,r:9,t:"bank"},
  {a:57218,n:"Rightel Communication Service Company PJS",adj:3,r:109,t:"mobile",ip:"5.232.0.0/13"},
  {a:56632,n:"Aryan Satellite Co. (Private Joint Stock)",adj:3,r:11,t:"isp"},
  {a:56547,n:"Tehran Municipality ICT Organization",adj:3,r:10,t:"gov"},
  {a:5618,n:"DP IRAN PLC",adj:3,r:12,t:"isp"},
  {a:51280,n:"Parsian Electronic Commerce PJSC",adj:3,r:3,t:"bank"},
  {a:50733,n:"Ertebat Gostaran Bina PJSC",adj:3,r:4,t:"isp"},
  {a:49433,n:"Bank Refah Kargaran",adj:3,r:3,t:"bank"},
  {a:49099,n:"Tadbir Pardaz IT Group LTD",adj:3,r:10,t:"hosting"},
  {a:48715,n:"Sefroyek Pardaz Engineering PJSC (3rd)",adj:3,r:75,t:"hosting"},
  {a:48359,n:"Hesabgar Pardaz Gharb PJSC",adj:3,r:63,t:"isp"},
  {a:44932,n:"Fannavaran-e Idea Pardaz-e Saba PJSC",adj:3,r:15,t:"hosting"},
  {a:44244,n:"Iran Cell Service and Communication (Irancell)",adj:3,r:460,t:"mobile",ip:"5.64.0.0/11, 100.64.0.0/10"},
  {a:43510,n:"Mehvar Machine",adj:3,r:16,t:"hosting"},
  {a:43211,n:"Noavaran Fan Avazeh Co. PJS",adj:3,r:4,t:"hosting"},
  {a:42440,n:"Rayaneh Danesh Golestan Complex (RDG)",adj:3,r:191,t:"isp"},
  {a:41689,n:"Asiatech Data Transmission (Edge Network)",adj:3,r:1,t:"dc"},
  {a:39650,n:"Atrin Information & Communications Tech PJS",adj:3,r:16,t:"isp"},
  {a:39364,n:"Hormoz IT & Network Waves Connection Co.",adj:3,r:4,t:"isp"},
  {a:34412,n:"Saba Abr Mizban LLC",adj:3,r:13,t:"hosting"},
  {a:29068,n:"University of Tehran",adj:3,r:6,t:"edu"},
  {a:215679,n:"Ideh Gozin Ertebatat e Romak Co. LTD",adj:3,r:5,t:"isp"},
  {a:215671,n:"Peimayesh Ertebat Oxin Co.(PJSC)",adj:3,r:4,t:"isp"},
  {a:214570,n:"Pishgam Rayan Dadeh Pajooh PJSC",adj:3,r:7,t:"hosting"},
  {a:213969,n:"Rayanesh Pardis Saman PJSC",adj:3,r:4,t:"hosting"},
  {a:211162,n:"Modiriat Saderat Ozhan Mashregh Pars Co.",adj:3,r:4,t:"hosting"},
  {a:210392,n:"Azarakhsh Ava-e Ahvaz Co",adj:3,r:15,t:"isp"},
  {a:208161,n:"Pars Shabakeh Azarakhsh LLC",adj:3,r:38,t:"hosting"},
  {a:205585,n:"Noyan Abr Arvan Co. (ArvanCloud-2)",adj:3,r:5,t:"cdn"},
  {a:204955,n:"Vista Samaneh ASA Company (PJS)",adj:3,r:4,t:"hosting"},
  {a:204544,n:"Dade Pardazi Mobinhost Co LTD (2)",adj:3,r:6,t:"hosting"},
  {a:204213,n:"Netmihan Communication Company Ltd",adj:3,r:20,t:"hosting"},
  {a:203684,n:"Imen Sanat Novin Alighapoo PJS Co.",adj:3,r:13,t:"hosting"},
  {a:203616,n:"Paya Kian Parham Co. (PJS)",adj:3,r:4,t:"hosting"},
  {a:202391,n:"Cooperative Afra ertebatat-e-sabet-e Rasa",adj:3,r:48,t:"isp"},
  {a:201442,n:"IR IRAN Civil Aviation Authority",adj:3,r:3,t:"gov"},
  {a:197207,n:"Mobile Communication Company of Iran (MCI/همراه اول)",adj:3,r:830,t:"mobile",ip:"5.114.0.0/15, 5.116.0.0/14, 5.120.0.0/13, 37.32.0.0/12"},
  {a:9147,n:"Homaye Jahan Nama Co.",adj:2,r:40,t:"isp"},
  {a:8868,n:"Khallagh Borhan Market Dev.",adj:2,r:12,t:"hosting"},
  {a:64414,n:"Rasaneh Ayandeh Iranian Co PJS",adj:2,r:4,t:"hosting"},
  {a:62265,n:"Mahan Air PJSC",adj:2,r:3,t:"corp"},
  {a:62250,n:"SINA ATINET Company (Ltd)",adj:2,r:11,t:"hosting"},
  {a:62229,n:"Fars News Agency",adj:2,r:3,t:"gov"},
  {a:62198,n:"Melal Credit Company",adj:2,r:4,t:"bank"},
  {a:62173,n:"Sepehr Saye Ban Shokoufaei Company",adj:2,r:3,t:"hosting"},
  {a:61248,n:"Ferdowsi University of Mashhad",adj:2,r:4,t:"edu"},
  {a:61246,n:"IRAN METEOROLOGICAL ORGANIZATION",adj:2,r:3,t:"gov"},
  {a:61209,n:"University of Sistan and Baluchestan",adj:2,r:4,t:"edu"},
  {a:61129,n:"Islamic Azad University",adj:2,r:4,t:"edu"},
  {a:60811,n:"Saipa Yadak Co. PLC",adj:2,r:1,t:"corp"},
  {a:60407,n:"Tourism Bank (Public Joint Stock)",adj:2,r:4,t:"bank"},
  {a:60315,n:"Tehran Securities Exchange Tech Mgmt",adj:2,r:5,t:"bank"},
  {a:60138,n:"Naroon Intelligent Communications LTD",adj:2,r:4,t:"isp"},
  {a:60077,n:"Asre Dadeha Asiatech",adj:2,r:18,t:"dc"},
  {a:60014,n:"Abramad Technological Infra Dev. PJS",adj:2,r:3,t:"hosting"},
  {a:59962,n:"Shiraz University",adj:2,r:20,t:"edu"},
  {a:59912,n:"University of Zanjan",adj:2,r:4,t:"edu"},
  {a:59884,n:"PERSIA TELECOM COMPANY",adj:2,r:5,t:"isp"},
  {a:59838,n:"Naghsh Awal Keyfiat PJSC",adj:2,r:3,t:"hosting"},
  {a:59754,n:"Bank of Industry and Mine PJSC",adj:2,r:4,t:"bank"},
  {a:59708,n:"Rayan Hamafza Company",adj:2,r:6,t:"hosting"},
  {a:59703,n:"Parvaresh Dadeha Co.",adj:2,r:9,t:"hosting"},
  {a:59623,n:"Zarin Amol Gozar Technology Dev.",adj:2,r:2,t:"hosting"},
  {a:59580,n:"Batterflyai Media ltd.",adj:2,r:3,t:"hosting"},
  {a:59573,n:"Sari System Bandarabas Company LLC",adj:2,r:2,t:"hosting"},
  {a:59506,n:"Shiraz University of Medical Sciences",adj:2,r:20,t:"edu"},
  {a:58303,n:"Rasana Pishtaz Iranian Service Coop.",adj:2,r:6,t:"isp"},
  {a:58262,n:"Negah Roshan Pars Company (PJS)",adj:2,r:11,t:"hosting"},
  {a:57986,n:"Sigma IT Infrastructures Dev.",adj:2,r:5,t:"hosting"},
  {a:57687,n:"Abzarhaye Farsi Shabakeh Co.",adj:2,r:4,t:"hosting"},
  {a:57577,n:"Iran Power Generation & Distribution",adj:2,r:4,t:"corp"},
  {a:57563,n:"Isfahan Univ. of Medical Sciences",adj:2,r:4,t:"edu"},
  {a:57497,n:"Faraso Samaneh Pasargad Ltd.",adj:2,r:29,t:"hosting"},
  {a:57474,n:"Nazhin Sepahan IT and data processing",adj:2,r:5,t:"hosting"},
  {a:57292,n:"ICT Research Institute (ITRC)",adj:2,r:6,t:"edu"},
  {a:57235,n:"Chapar Rasaneh LLC",adj:2,r:20,t:"hosting"},
  {a:56861,n:"Iranian Information Technology Company PLC",adj:2,r:6,t:"hosting"},
  {a:56548,n:"Negin Ertebatate Ava Company PJS",adj:2,r:5,t:"isp"},
  {a:56503,n:"PJSC Badr Rayan Jonoob",adj:2,r:45,t:"isp"},
  {a:52155,n:"Caspian Applied Systems Services",adj:2,r:3,t:"hosting"},
  {a:52140,n:"UNHCR",adj:2,r:2,t:"gov"},
  {a:52070,n:"Parsian Bank",adj:2,r:4,t:"bank"},
  {a:51785,n:"Karafarin Bank Plc.",adj:2,r:5,t:"bank"},
  {a:51618,n:"Eghtesad Novin Bank PJSC",adj:2,r:6,t:"bank"},
  {a:51554,n:"Pars Oil & Gas Company",adj:2,r:3,t:"corp"},
  {a:51469,n:"Petiak System Co JSC",adj:2,r:21,t:"hosting"},
  {a:51241,n:"Islamic Republic of Iran Post PJSC",adj:2,r:9,t:"gov"},
  {a:50692,n:"Iran Khodro Co. P.J.S.",adj:2,r:3,t:"corp"},
  {a:50269,n:"GuilaNet",adj:2,r:3,t:"isp"},
  {a:50114,n:"Kerman Car Industry (Saipa) PLC",adj:2,r:2,t:"corp"},
  {a:50057,n:"Parvaz System Info Tech Company",adj:2,r:6,t:"hosting"},
  {a:49847,n:"Pardazeshgar Ray Azma Co. Ltd.",adj:2,r:16,t:"hosting"},
  {a:49148,n:"Atieh Dadeh Pardaz PJSC",adj:2,r:11,t:"hosting"},
  {a:49103,n:"Asr-e Enteghal-e Dadeha Company",adj:2,r:17,t:"hosting"},
  {a:48944,n:"Khalij Fars Ettela Resan LTD",adj:2,r:30,t:"isp"},
  {a:48903,n:"Rasaneh Mehr Vatan Co. PJS",adj:2,r:4,t:"isp"},
  {a:47643,n:"Khallagh Borhan (2nd AS)",adj:2,r:1,t:"hosting"},
  {a:47603,n:"Zirsakht Pishro Abr Damavand PJS",adj:2,r:2,t:"hosting"},
  {a:47216,n:"Ettelaat Fanavarn-E Tookan Co Ltd",adj:2,r:6,t:"hosting"},
  {a:44607,n:"Khallagh Borhan (3rd AS)",adj:2,r:1,t:"hosting"},
  {a:44436,n:"Toosee Ertebatat Damavand",adj:2,r:3,t:"isp"},
  {a:44208,n:"Farahoosh Dena PLC",adj:2,r:70,t:"isp"},
  {a:43657,n:"Novin Insurance Co. PJS",adj:2,r:5,t:"corp"},
  {a:43528,n:"Behpardaz Jahan PJSC",adj:2,r:4,t:"hosting"},
  {a:42907,n:"Research Institute Of Petroleum Industry",adj:2,r:13,t:"edu"},
  {a:42586,n:"IRIB (Islamic Republic of Iran Broadcasting)",adj:2,r:15,t:"gov"},
  {a:41797,n:"Apadana Ceram Co PJSC",adj:2,r:1,t:"corp"},
  {a:41061,n:"Iran Zamin Bank PJSC",adj:2,r:7,t:"bank"},
  {a:35615,n:"Middle East Bank (PJSC)",adj:2,r:10,t:"bank"},
  {a:35043,n:"Allameh Tabataba'i University",adj:2,r:4,t:"edu"},
  {a:34947,n:"Alibaba Travel Company (LTD)",adj:2,r:3,t:"corp"},
  {a:34871,n:"Part Financial Info Processing Co.",adj:2,r:2,t:"bank"},
  {a:34513,n:"Tarashe Sabz Tehran Co. Ltd.",adj:2,r:13,t:"hosting"},
  {a:29079,n:"IRNA",adj:2,r:17,t:"gov"},
  {a:216074,n:"Arvin Data Transfer Co. Ltd.",adj:2,r:2,t:"hosting"},
  {a:216054,n:"Taymaz Gostaran Naghshe Almas Co.",adj:2,r:6,t:"hosting"},
  {a:215496,n:"DyarWeb Information Technology Ltd",adj:2,r:2,t:"hosting"},
  {a:215350,n:"Abr Ayande Iranian Co. (PJS)",adj:2,r:3,t:"hosting"},
  {a:21419,n:"PISHTAZE E JADID INFORMATION CO.",adj:2,r:7,t:"hosting"},
  {a:213953,n:"Mizban Dadeh Pardis Ltd",adj:2,r:6,t:"hosting"},
  {a:213775,n:"Shabake Tarh Madar Iranian PJS Co.",adj:2,r:5,t:"hosting"},
  {a:213732,n:"Peyman Ertebatat Pouya Company",adj:2,r:12,t:"hosting"},
  {a:213727,n:"Varesh Cloud Hosting LLC",adj:2,r:7,t:"hosting"},
  {a:213644,n:"Iranian Server Processing LLC",adj:2,r:4,t:"hosting"},
  {a:213069,n:"Maya Pardazesh Iranian LLC",adj:2,r:8,t:"hosting"},
  {a:212939,n:"Lamerd Info & Comm. Technology Co.",adj:2,r:9,t:"isp"},
  {a:212227,n:"Ahvaz Jundishapur Univ. Medical Sci.",adj:2,r:2,t:"edu"},
  {a:212216,n:"Netafraz Iranian Ltd.",adj:2,r:10,t:"hosting"},
  {a:212036,n:"Parsway Shomal Company Ltd",adj:2,r:4,t:"hosting"},
  {a:211904,n:"Asre Pardazeshe Ettelaate Amin (2nd)",adj:2,r:19,t:"hosting"},
  {a:210707,n:"Dadeh Pardazesh Boroumand Kerman LLC",adj:2,r:5,t:"hosting"},
  {a:210705,n:"Ali Monfared",adj:2,r:10,t:"hosting"},
  {a:210474,n:"Parsway Shomal Company Ltd (2nd)",adj:2,r:2,t:"hosting"},
  {a:21005,n:"Gostaresh Dade AKO Fanavaran Co LLC",adj:2,r:7,t:"hosting"},
  {a:209836,n:"Toesegaran Shabakeh Arseh Novin Ltd",adj:2,r:16,t:"hosting"},
  {a:208703,n:"Central Securities Depository",adj:2,r:4,t:"bank"},
  {a:208675,n:"Hamrah Pardaz Zarin PJS",adj:2,r:4,t:"hosting"},
  {a:208072,n:"Eligasht Air Travel Co.",adj:2,r:2,t:"corp"},
  {a:207796,n:"Sourena Pardazesh Arya Software LLC",adj:2,r:4,t:"hosting"},
  {a:206862,n:"Fereidoon Hedayatinia",adj:2,r:3,t:"hosting"},
  {a:206596,n:"Computer Research Center of Islamic Sciences",adj:2,r:8,t:"edu"},
  {a:206345,n:"Ayandeh Afzayeh Karaneh Co PJS",adj:2,r:5,t:"hosting"},
  {a:205837,n:"Sadad Electronic Payment Company",adj:2,r:4,t:"bank"},
  {a:205643,n:"Central Insurance of Iran",adj:2,r:7,t:"corp"},
  {a:205588,n:"Islamic Propagation Office of Qom Seminary",adj:2,r:3,t:"gov"},
  {a:205521,n:"Rahyab Payam Gostaran Co.",adj:2,r:4,t:"hosting"},
  {a:205229,n:"Rahnamoun Rayaneh Ertebatat Co.",adj:2,r:7,t:"hosting"},
  {a:204781,n:"Iran Mercantile Exchange (BOURS KALAYE)",adj:2,r:2,t:"bank"},
  {a:204533,n:"Hezardastan Unit Cloud Computing (2nd)",adj:2,r:2,t:"hosting"},
  {a:203951,n:"Tosan PJSC",adj:2,r:4,t:"hosting"},
  {a:203102,n:"Kerman University of Medical Sciences",adj:2,r:4,t:"edu"},
  {a:202735,n:"Communication Regulatory Authority (CRA)",adj:2,r:5,t:"gov"},
  {a:202251,n:"Padiz-Daderesan-Company",adj:2,r:90,t:"hosting"},
  {a:201259,n:"Pardakht Electronic Pasargad (PEP)",adj:2,r:5,t:"bank"},
  {a:200436,n:"Patron Technology Persia Ltd",adj:2,r:2,t:"hosting"},
  {a:200324,n:"Mizban Abri Iman Iranian LLC",adj:2,r:3,t:"hosting"},
  {a:200312,n:"Golrang System Co. P.J.S",adj:2,r:4,t:"corp"},
  {a:200296,n:"Dadeh Gostar Sina Shiraz PJSC",adj:2,r:7,t:"hosting"},
  {a:197946,n:"Amnpardaz Soft Corp. (CloudGuard)",adj:2,r:3,t:"cdn"},
  {a:16286,n:"University of Kashan",adj:2,r:4,t:"edu"},
  {a:15611,n:"Iranian Research Org. for Science & Tech",adj:2,r:5,t:"edu"},
  // 1-adjacency ASNs (leaf nodes)
  {a:64458,n:"Mizban Dade Pasargad LLC",adj:1,r:6,t:"hosting"},
  {a:64434,n:"Mizban Amvaj Sahel Sepehr Bushehr",adj:1,r:2,t:"hosting"},
  {a:64428,n:"Mizban Web Paytakht Co. Ltd.",adj:1,r:4,t:"hosting"},
  {a:64422,n:"SIMA RAYAN SHARIF CO. (LTD.)",adj:1,r:1,t:"hosting"},
  {a:64399,n:"Farhang Azma Communications (2nd)",adj:1,r:2,t:"isp"},
  {a:62334,n:"Seyed Amir Tabatabaei Anaraki",adj:1,r:5,t:"hosting"},
  {a:62318,n:"Bimeh Ma PJSC",adj:1,r:1,t:"corp"},
  {a:62238,n:"Sina Financial & Investment Holding",adj:1,r:1,t:"bank"},
  {a:62196,n:"Rayan Ravesh Sena Ltd",adj:1,r:3,t:"hosting"},
  {a:62140,n:"Rightel Communication (2nd AS)",adj:1,r:2,t:"mobile"},
  {a:62137,n:"Manzoomeh Negaran Co. (PJS)",adj:1,r:2,t:"hosting"},
  {a:62039,n:"Iran Power Plant (MAPNA) PJS",adj:1,r:2,t:"corp"},
  {a:61962,n:"Sepahan Mapna Equipment Eng. PJSC",adj:1,r:2,t:"corp"},
  {a:61362,n:"Mashhad Municipality ICT Org.",adj:1,r:1,t:"gov"},
  {a:61250,n:"Ayandeh Bank",adj:1,r:1,t:"bank"},
  {a:61176,n:"City Development and Innovation PJSC",adj:1,r:1,t:"gov"},
  {a:61061,n:"Parsan Lin Co. PJS (3rd AS)",adj:1,r:1,t:"dc"},
  {a:61055,n:"Roshangar Rayaneh Tehran Co. Ltd.",adj:1,r:4,t:"hosting"},
  {a:61036,n:"Fanava Group (3rd AS)",adj:1,r:1,t:"dc"},
  {a:60887,n:"Intl Systems Eng & Automation PJSC",adj:1,r:1,t:"corp"},
  {a:60786,n:"Ava Mehr Informatics Company",adj:1,r:1,t:"hosting"},
  {a:60637,n:"Fanava Group (4th AS)",adj:1,r:1,t:"dc"},
  {a:60605,n:"Damavand Electronic Card Company",adj:1,r:1,t:"bank"},
  {a:60577,n:"Behvar Engineering Design Co.",adj:1,r:1,t:"corp"},
  {a:60562,n:"Ministry Of Health and Medical Education",adj:1,r:1,t:"gov"},
  {a:60516,n:"Bank Ghavamin",adj:1,r:1,t:"bank"},
  {a:60374,n:"Aria Web Development LLC",adj:1,r:1,t:"hosting"},
  {a:60340,n:"Saipa Automobile Manufacturing",adj:1,r:1,t:"corp"},
  {a:60178,n:"Mohammad Sheikhe Sajadie",adj:1,r:3,t:"hosting"},
  {a:60148,n:"Iran Information Technology PJSC (2nd)",adj:1,r:19,t:"isp"},
  {a:59961,n:"Road Maintenance & Transportation Org",adj:1,r:2,t:"gov"},
  {a:59882,n:"Persia System Kashan Ltd",adj:1,r:1,t:"hosting"},
  {a:59797,n:"Industrial Projects Mgmt Co. of Iran",adj:1,r:1,t:"corp"},
  {a:59794,n:"Amirkabir University of Technology",adj:1,r:4,t:"edu"},
  {a:59757,n:"Sarmad Insurance PJSC",adj:1,r:1,t:"corp"},
  {a:59691,n:"Pouya Shabakeh Asr Co.",adj:1,r:1,t:"hosting"},
  {a:59643,n:"Abr Afzar Sedna Ertebat Co.",adj:1,r:1,t:"hosting"},
  {a:59635,n:"Dadeh Pardazan Mojtame Hormoz Co.",adj:1,r:1,t:"hosting"},
  {a:59553,n:"Jahrom Univ. of Medical Sciences",adj:1,r:1,t:"edu"},
  {a:59501,n:"Rahbord Houshmand Shahr PJSC",adj:1,r:1,t:"hosting"},
  {a:59442,n:"GOSTARESH-E-ERTEBATAT-E MABNA (2nd)",adj:1,r:1,t:"isp"},
  {a:59431,n:"Ravand Tazeh Co. PJS.",adj:1,r:11,t:"hosting"},
  {a:58333,n:"Saman Insurance Co.",adj:1,r:2,t:"corp"},
  {a:58331,n:"Rayaneh Asr-e Ertebat Bam Co.",adj:1,r:2,t:"hosting"},
  {a:58256,n:"Rayaneh Gostar Farzanegan Ahwaz Co.",adj:1,r:29,t:"hosting"},
  {a:58169,n:"Iran Grid Management Company (IGMC)",adj:1,r:1,t:"corp"},
  {a:58125,n:"Trade Promotion Organization Of Iran",adj:1,r:1,t:"gov"},
  {a:58104,n:"University of Isfahan",adj:1,r:2,t:"edu"},
  {a:58081,n:"Baloot Communication Network PLC",adj:1,r:3,t:"hosting"},
  {a:58080,n:"Honar Rayaneh Pooya Andisheh PJSC",adj:1,r:3,t:"hosting"},
  {a:58053,n:"Tam Iran Khodro Company",adj:1,r:1,t:"corp"},
  {a:57461,n:"Poshtkar Rayaneh Kharg Company PJS",adj:1,r:3,t:"hosting"},
  {a:57366,n:"Islamic Republic of Iran Post (2nd)",adj:1,r:1,t:"gov"},
  {a:57241,n:"Maskan Bank",adj:1,r:2,t:"bank"},
  {a:57230,n:"Aria Web Development LLC (2nd)",adj:1,r:1,t:"hosting"},
  {a:57067,n:"KEYANA Info Technology Co. Ltd.",adj:1,r:1,t:"hosting"},
  {a:56749,n:"Roshangaran Ertebatat Rayaneh PJSC",adj:1,r:2,t:"hosting"},
  {a:56703,n:"MEHR AVA GOSTAR PARSIAN Info Eng.",adj:1,r:2,t:"hosting"},
  {a:56616,n:"Tarahan Shabake Sharif LTD",adj:1,r:9,t:"hosting"},
  {a:56486,n:"Qom Municipality",adj:1,r:1,t:"gov"},
  {a:56466,n:"Pars Fonoun Ofogh IT & Comm Co.",adj:1,r:1,t:"hosting"},
  {a:56461,n:"Isfahan Municipality IT Organization",adj:1,r:2,t:"gov"},
  {a:56402,n:"Dadeh Gostar Asr Novin P.J.S. Co.",adj:1,r:2,t:"hosting"},
  {a:56375,n:"Imam Khomeini Relief Foundation",adj:1,r:3,t:"gov"},
  {a:5627,n:"Shahrood University of Technology",adj:1,r:1,t:"edu"},
  {a:5542,n:"Ministry of Health",adj:1,r:10,t:"gov"},
  {a:5484,n:"Shabakeh Gostar Shahriyar Co.",adj:1,r:6,t:"isp"},
  {a:52209,n:"Atis Omran Sevin PSJ",adj:1,r:1,t:"hosting"},
  {a:52196,n:"Tehran Regional Electricity JSC",adj:1,r:1,t:"corp"},
  {a:52049,n:"Iranian Net Communication & Electronic",adj:1,r:1,t:"hosting"},
  {a:51897,n:"MIHAN COMMUNICATION SYSTEMS CO.",adj:1,r:1,t:"hosting"},
  {a:51788,n:"Part Payam Paya LLC",adj:1,r:5,t:"hosting"},
  {a:51777,n:"Alborz Insurance Company",adj:1,r:1,t:"corp"},
  {a:51759,n:"Pirooz Leen LLC",adj:1,r:6,t:"hosting"},
  {a:51460,n:"Sina Bank",adj:1,r:2,t:"bank"},
  {a:51411,n:"Toos-Ashena Pjsc",adj:1,r:2,t:"hosting"},
  {a:51355,n:"Orum Torkan Rayaneh LLC",adj:1,r:2,t:"hosting"},
  {a:50855,n:"Resalat Interest-free loaning Bank",adj:1,r:1,t:"bank"},
  {a:50749,n:"Yaghoot Pars Asia Cooperative Co.",adj:1,r:6,t:"hosting"},
  {a:50558,n:"Rayaneh Pardazan Baran Co. Ltd.",adj:1,r:22,t:"hosting"},
  {a:50177,n:"SHETAB INFO PROCESSING CO",adj:1,r:1,t:"bank"},
  {a:49972,n:"NAMAVARAN (FANHAB) PJS",adj:1,r:1,t:"hosting"},
  {a:49680,n:"Armaghan Rahe Talaie",adj:1,r:12,t:"hosting"},
  {a:49596,n:"Fara Negar Pardaz Noor Khuzestan",adj:1,r:8,t:"hosting"},
  {a:49556,n:"Web Dadeh Paydar Co (Ltd)",adj:1,r:50,t:"hosting"},
  {a:49382,n:"FANAVARI HAMRAH PAYDA Co.",adj:1,r:6,t:"hosting"},
  {a:49228,n:"Hormozgan Univ. Medical Sciences",adj:1,r:1,t:"edu"},
  {a:49207,n:"Sangan Khorasan Steel Mineral Co.",adj:1,r:1,t:"corp"},
  {a:48762,n:"Iran Aseman Airlines PJSC",adj:1,r:1,t:"corp"},
  {a:48608,n:"Mellat Insurance Public JSC",adj:1,r:1,t:"corp"},
  {a:48601,n:"Mobtaker Tejarat Novin Vira Ltd",adj:1,r:1,t:"hosting"},
  {a:48555,n:"Iranian Information Technology PJSC",adj:1,r:6,t:"hosting"},
  {a:48431,n:"Bozorg Net-e Aria",adj:1,r:10,t:"hosting"},
  {a:48391,n:"Pars Data Processing Company (LTD)",adj:1,r:9,t:"hosting"},
  {a:48309,n:"Ariana Gostar Spadana (PJSC)",adj:1,r:25,t:"isp"},
  {a:48289,n:"Dadeh Pardazan Sabz Alborz Co.",adj:1,r:1,t:"hosting"},
  {a:48281,n:"Abr Tose'eh Darya Group Co. PJSC",adj:1,r:1,t:"hosting"},
  {a:48121,n:"Computer Research Ctr Islamic Seminary Isfahan",adj:1,r:1,t:"edu"},
  {a:48029,n:"NOAVARAN SHABAKEH SABZ MEHREGAN (2nd)",adj:1,r:3,t:"hosting"},
  {a:47843,n:"TOSE'EH ERTEBATAT NOVIN ARIA CO",adj:1,r:2,t:"isp"},
  {a:47817,n:"Bank Pasargad PJSC",adj:1,r:2,t:"bank"},
  {a:47430,n:"Arman White Water Way PJS",adj:1,r:1,t:"hosting"},
  {a:47262,n:"Hamara System Tabriz Eng. Co.",adj:1,r:4,t:"hosting"},
  {a:47188,n:"Press TV Co.",adj:1,r:1,t:"gov"},
  {a:44410,n:"Towse'eh Sarmayeh Gozari Entekhab Group",adj:1,r:2,t:"corp"},
  {a:44243,n:"Iman Hamrah Behpardaz Co.",adj:1,r:1,t:"hosting"},
  {a:44090,n:"Enteghal Dadeh Mahan Co. PJSC",adj:1,r:13,t:"isp"},
  {a:44045,n:"Kish Iran Credit Card Corp.",adj:1,r:2,t:"bank"},
  {a:43965,n:"Tehran Univ. of Medical Science",adj:1,r:4,t:"edu"},
  {a:43487,n:"Saman Electronic Payment Kish PJS",adj:1,r:4,t:"bank"},
  {a:43212,n:"Pejvak Ertebatat Atiyeh Roshan Co.",adj:1,r:13,t:"isp"},
  {a:43005,n:"Pishgaman Tejarat Sayar Co.",adj:1,r:1,t:"hosting"},
  {a:42990,n:"Bank Saderat Iran PJSC",adj:1,r:1,t:"bank"},
  {a:42867,n:"National Iranian Oil Company PJSC",adj:1,r:3,t:"corp"},
  {a:42750,n:"Marun Petrochemical Co.",adj:1,r:1,t:"corp"},
  {a:42468,n:"Behin Ertebatat Faragir Co. Ltd",adj:1,r:4,t:"isp"},
  {a:42288,n:"Shahkar Towse'e Tejarat Mana PJSC",adj:1,r:1,t:"hosting"},
  {a:42043,n:"Parsian High Tech Company PJSC",adj:1,r:5,t:"hosting"},
  {a:42019,n:"Aftab Communications & Informatics PJS",adj:1,r:1,t:"isp"},
  {a:41856,n:"Pardazesh Rayaneh Bita Co.Ltd",adj:1,r:4,t:"hosting"},
  {a:41620,n:"Iran University Of Science and Technology",adj:1,r:2,t:"edu"},
  {a:41152,n:"Ertebatat Fara Gostar Shargh PJSC",adj:1,r:2,t:"isp"},
  {a:39571,n:"Sadad Informatics Corporation PJSC",adj:1,r:4,t:"bank"},
  {a:39501,n:"Parvaresh Dadeha Co. PJS",adj:1,r:76,t:"hosting"},
  {a:39466,n:"Ahang Rayan Malayer Co. LTD",adj:1,r:1,t:"hosting"},
  {a:39308,n:"ANDISHE SABZ KHAZAR CO.",adj:1,r:13,t:"isp"},
  {a:39200,n:"Institute for Research in Fundamental Sciences (IPM)",adj:1,r:1,t:"edu"},
  {a:35766,n:"Mizbani Dadehaye Mabna PJSC",adj:1,r:8,t:"hosting"},
  {a:35690,n:"IRAN INSURANCE JSC",adj:1,r:3,t:"corp"},
  {a:35285,n:"Inst. Research Fundamental Sciences (2nd)",adj:1,r:2,t:"edu"},
  {a:35088,n:"Rahyab Rayaneh Gostar",adj:1,r:1,t:"hosting"},
  {a:34592,n:"Iranian Presidential Administration",adj:1,r:3,t:"gov"},
  {a:34369,n:"Aria Shatel PJSC (Shatel-2)",adj:1,r:39,t:"isp"},
  {a:31476,n:"Morva System Eng. Technical Co.",adj:1,r:2,t:"hosting"},
  {a:31303,n:"National Iranian Oil Company",adj:1,r:1,t:"corp"},
  {a:31182,n:"SAMAN BANK PJSC",adj:1,r:5,t:"bank"},
  {a:31175,n:"Securities and Exchange Organization",adj:1,r:1,t:"gov"},
  {a:30902,n:"Neda Rayaneh (Gostaresh Etelaat)",adj:1,r:7,t:"isp"},
  {a:29577,n:"Isfahan University of Technology",adj:1,r:17,t:"edu"},
  {a:29077,n:"MOSHAVERIN PARSAYE BARIN Co.",adj:1,r:2,t:"hosting"},
  {a:25264,n:"Afagh Andish Dadeh Pardis Co. Ltd",adj:1,r:8,t:"hosting"},
  {a:24707,n:"Melli Pakhsh Faravardehay Nafti Iran",adj:1,r:2,t:"corp"},
  {a:216417,n:"Mahdi Dehestani",adj:1,r:1,t:"hosting"},
  {a:216344,n:"Enteghal Dade Arya Sarv Co.",adj:1,r:2,t:"hosting"},
  {a:216205,n:"Amn Gostare Hasin Co",adj:1,r:1,t:"hosting"},
  {a:216131,n:"Dadeh Gostar Parmis PJS Company",adj:1,r:5,t:"hosting"},
  {a:216125,n:"Avaye Etminan Asset Management PJSC",adj:1,r:1,t:"bank"},
  {a:215974,n:"Taliya Communicational Development Co.",adj:1,r:1,t:"isp"},
  {a:215938,n:"Mizban Pardazesh Nasle Farda PJSC",adj:1,r:2,t:"hosting"},
  {a:215850,n:"PJSC Toseh Etemad Vosoogh Gostar",adj:1,r:1,t:"hosting"},
  {a:215767,n:"Mizban Pardazesh Pouyan LLC",adj:1,r:1,t:"hosting"},
  {a:215746,n:"Dadeh Gostaran Webideh Co. Ltd.",adj:1,r:1,t:"hosting"},
  {a:215708,n:"Mobin Arvand Infrastructure Co. LTD",adj:1,r:1,t:"hosting"},
  {a:215700,n:"Mabna Financial Data Processing PJS",adj:1,r:1,t:"bank"},
  {a:215655,n:"Ertebatat Dourbord Fars Eng. Co. PJSC",adj:1,r:1,t:"isp"},
  {a:215633,n:"Abr Baran Information Technologists LLC",adj:1,r:3,t:"hosting"},
  {a:215351,n:"Mohammadreza Gholami",adj:1,r:1,t:"hosting"},
  {a:215285,n:"Bonyan Sepehr Kasir PJSC",adj:1,r:1,t:"hosting"},
  {a:214923,n:"AmirAbbas Moghanloo",adj:1,r:1,t:"hosting"},
  {a:214858,n:"Ehsan Hosseini Sabzevar",adj:1,r:1,t:"hosting"},
  {a:214824,n:"Abr Gostar Arianet LLC",adj:1,r:1,t:"hosting"},
  {a:214805,n:"Kimiyagaran Padideh Modern Co. LLC",adj:1,r:1,t:"hosting"},
  {a:214751,n:"Rahpooyan Pardazesh Gostar Sahra",adj:1,r:1,t:"hosting"},
  {a:214567,n:"Mizbani Hooshmand Mehr Afarin PJSC",adj:1,r:3,t:"hosting"},
  {a:214515,n:"Amir Mohammad Masoudi",adj:1,r:1,t:"hosting"},
  {a:214475,n:"Iran Tax Affairs Organisation",adj:1,r:1,t:"gov"},
  {a:214431,n:"Mizban Gostar Dade Alvand Ltd",adj:1,r:5,t:"hosting"},
  {a:214399,n:"Parsian Technology Innovative Solution",adj:1,r:3,t:"hosting"},
  {a:214361,n:"Mizban Dadeh Pardazi Pasargad Ltd",adj:1,r:1,t:"hosting"},
  {a:214270,n:"Amn Electronic Kashef Mgmt Co. PJSC",adj:1,r:2,t:"hosting"},
  {a:214263,n:"Rayan Bours PJSC",adj:1,r:2,t:"bank"},
  {a:214225,n:"Sabz Pardazesh System Ghadir Co.",adj:1,r:1,t:"hosting"},
  {a:214184,n:"Seyed M. Ehsan MirGhafori",adj:1,r:1,t:"hosting"},
  {a:214151,n:"Amin Asia Cloud Data PJSC",adj:1,r:2,t:"hosting"},
  {a:214088,n:"Hessam Isaei (Mahallat Network)",adj:1,r:1,t:"hosting"},
  {a:213895,n:"Ayande sazan pardazesh amn ltd.",adj:1,r:1,t:"hosting"},
  {a:213852,n:"Tose'e Shabakeh Azad Ltd",adj:1,r:4,t:"hosting"},
  {a:213807,n:"Fanavaran Mehr Vatan Tehran Server Group",adj:1,r:50,t:"hosting"},
  {a:213745,n:"VASLANDISH-AN SEPID PJSC",adj:1,r:1,t:"hosting"},
  {a:213682,n:"Charisma Financial Info Processing PJSC",adj:1,r:1,t:"bank"},
  {a:213665,n:"PARMIN CLOUD COMPUTING LLC",adj:1,r:3,t:"hosting"},
  {a:213531,n:"Shabakeh Dadehaye Houshmand Iranian",adj:1,r:1,t:"hosting"},
  {a:213222,n:"Tida Data Processing Ltd",adj:1,r:2,t:"hosting"},
  {a:212907,n:"Hamkaran System Co. PJS",adj:1,r:2,t:"hosting"},
  {a:212631,n:"Ava Katan Qeshm Co PJSC",adj:1,r:1,t:"hosting"},
  {a:212607,n:"Saeid Shahrokhi",adj:1,r:2,t:"hosting"},
  {a:212544,n:"Darvag Cloud Infrastructure Innovators",adj:1,r:3,t:"hosting"},
  {a:212476,n:"Barmak Khotvaneh",adj:1,r:1,t:"hosting"},
  {a:212355,n:"Emdadkhodro Iran",adj:1,r:1,t:"corp"},
  {a:212328,n:"ALMA FAN AVARAN DEHKADE JAHANI Co.",adj:1,r:3,t:"hosting"},
  {a:212296,n:"Dade Pardazan Fahim Shahin Shahr",adj:1,r:1,t:"hosting"},
  {a:212161,n:"Ofogh Koroush Chain Store Public JSC",adj:1,r:1,t:"corp"},
];

const TYPE_COLORS = {
  transit: "#f59e0b", isp: "#3b82f6", dc: "#10b981", mobile: "#ec4899",
  hosting: "#8b5cf6", cdn: "#06b6d4", bank: "#f97316", edu: "#14b8a6",
  gov: "#eab308", corp: "#6b7280"
};
const TYPE_LABELS = {
  transit: "TRANSIT", isp: "ISP", dc: "DATACENTER", mobile: "MOBILE",
  hosting: "HOSTING", cdn: "CDN", bank: "BANK/FIN", edu: "ACADEMIC",
  gov: "GOV/STATE", corp: "CORPORATE"
};

function getChain(asn) {
  const m = UPSTREAM_MAP[asn];
  if (m) return m.chain;
  return "INTL → TIC → … → AS" + asn;
}

function getUpstream(asn) {
  const m = UPSTREAM_MAP[asn];
  if (!m) return null;
  if (m.up === "INTL") return "International";
  return "AS" + m.up;
}

export default function App() {
  const [search, setSearch] = useState("");
  const [typeFilter, setTypeFilter] = useState("all");
  const [sortBy, setSortBy] = useState("adj");
  const [expanded, setExpanded] = useState({});

  const filtered = useMemo(() => {
    let list = ALL_ASNS;
    if (search) {
      const q = search.toLowerCase();
      list = list.filter(a =>
        ("AS" + a.a).toLowerCase().includes(q) ||
        a.n.toLowerCase().includes(q) ||
        (a.ip || "").toLowerCase().includes(q) ||
        a.t.toLowerCase().includes(q)
      );
    }
    if (typeFilter !== "all") {
      if (typeFilter === "spoofable") {
        list = list.filter(a => a.s === "Y");
      } else {
        list = list.filter(a => a.t === typeFilter);
      }
    }
    if (sortBy === "adj") list = [...list].sort((a, b) => b.adj - a.adj);
    else if (sortBy === "routes") list = [...list].sort((a, b) => b.r - a.r);
    else if (sortBy === "asn") list = [...list].sort((a, b) => a.a - b.a);
    return list;
  }, [search, typeFilter, sortBy]);

  const toggleExpand = useCallback((asn) => {
    setExpanded(prev => ({ ...prev, [asn]: !prev[asn] }));
  }, []);

  const filterBtns = [
    { k: "all", l: "All" }, { k: "isp", l: "ISP" }, { k: "dc", l: "DC" },
    { k: "hosting", l: "Hosting" }, { k: "mobile", l: "Mobile" }, { k: "cdn", l: "CDN" },
    { k: "bank", l: "Bank" }, { k: "gov", l: "Gov" }, { k: "edu", l: "Edu" },
    { k: "corp", l: "Corp" }, { k: "spoofable", l: "⚠ Spoofable" }
  ];

  return (
    <div style={{ fontFamily: "'Segoe UI',system-ui,sans-serif", background: "#0f1117", color: "#e2e8f0", minHeight: "100vh" }}>
      {/* Header */}
      <div style={{ position: "sticky", top: 0, zIndex: 100, background: "rgba(15,17,23,0.92)", backdropFilter: "blur(12px)", borderBottom: "1px solid #1e293b", padding: "12px 16px" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap", maxWidth: 1400, margin: "0 auto" }}>
          <div style={{ background: "linear-gradient(135deg,#f59e0b,#f97316)", borderRadius: 6, width: 32, height: 32, display: "flex", alignItems: "center", justifyContent: "center", fontWeight: 800, fontSize: 14, color: "#000" }}>IR</div>
          <span style={{ fontWeight: 700, fontSize: 16 }}>Iran ASN Topology</span>
          <span style={{ color: "#64748b", fontSize: 13 }}>{filtered.length} / {ALL_ASNS.length} ASNs</span>
          <div style={{ flex: 1 }} />
          <span style={{ color: "#06b6d4", fontSize: 12, fontFamily: "monospace" }}>~13.4M IPv4 · 843 RIPE delegations · {ALL_ASNS.length} active</span>
        </div>
      </div>

      {/* Controls */}
      <div style={{ background: "#111827", borderBottom: "1px solid #1e293b", padding: "8px 16px" }}>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", maxWidth: 1400, margin: "0 auto" }}>
          <input
            value={search} onChange={e => setSearch(e.target.value)}
            placeholder="Search ASN, name, IP range, type..."
            style={{ flex: 1, minWidth: 200, padding: "6px 12px", background: "#1a2332", border: "1px solid #334155", borderRadius: 6, color: "#e2e8f0", fontSize: 13, outline: "none" }}
          />
          {filterBtns.map(b => (
            <button key={b.k} onClick={() => setTypeFilter(b.k)}
              style={{ padding: "4px 10px", borderRadius: 5, fontSize: 11, cursor: "pointer", border: "1px solid", fontWeight: 500,
                borderColor: typeFilter === b.k ? (b.k === "spoofable" ? "#ef4444" : "#3b82f6") : "#334155",
                background: typeFilter === b.k ? (b.k === "spoofable" ? "#ef4444" : "#3b82f6") : "#1a2332",
                color: typeFilter === b.k ? "#fff" : "#94a3b8" }}>
              {b.l}
            </button>
          ))}
          <select value={sortBy} onChange={e => setSortBy(e.target.value)}
            style={{ padding: "4px 8px", background: "#1a2332", border: "1px solid #334155", borderRadius: 5, color: "#94a3b8", fontSize: 11 }}>
            <option value="adj">Sort: Peers</option>
            <option value="routes">Sort: Routes</option>
            <option value="asn">Sort: ASN#</option>
          </select>
        </div>
      </div>

      {/* Info */}
      <div style={{ maxWidth: 1400, margin: "16px auto", padding: "0 16px" }}>
        <div style={{ padding: "12px 16px", background: "linear-gradient(135deg,rgba(245,158,11,0.06),rgba(59,130,246,0.06))", border: "1px solid rgba(245,158,11,0.2)", borderRadius: 8, fontSize: 12, lineHeight: 1.6, color: "#94a3b8" }}>
          <b style={{ color: "#f59e0b" }}>Hierarchy chain</b> shows the full upstream path for spoofing analysis (BCP38/RFC2827 is checked at each hop).
          <b style={{ color: "#ef4444" }}> ⚠ Spoofable</b> = observed to lack ingress filtering.
          Click any row to see IP ranges and details.
        </div>
      </div>

      {/* Table */}
      <div style={{ maxWidth: 1400, margin: "0 auto", padding: "0 16px 40px" }}>
        <div style={{ border: "1px solid #1e293b", borderRadius: 8, overflow: "hidden" }}>
          {/* Table header */}
          <div style={{ display: "grid", gridTemplateColumns: "90px 1fr 70px 60px 60px 200px", gap: 0, padding: "8px 12px", background: "#1a2332", borderBottom: "1px solid #1e293b", fontSize: 11, fontWeight: 600, color: "#64748b", textTransform: "uppercase", letterSpacing: 0.5 }}>
            <div>ASN</div><div>Organization</div><div>Type</div><div>Peers</div><div>Pfx</div><div>Upstream Chain</div>
          </div>

          {/* Rows */}
          {filtered.map(asn => {
            const chain = getChain(asn.a);
            const up = getUpstream(asn.a);
            const isExp = expanded[asn.a];
            const color = TYPE_COLORS[asn.t] || "#6b7280";
            return (
              <div key={asn.a}>
                <div
                  onClick={() => toggleExpand(asn.a)}
                  style={{ display: "grid", gridTemplateColumns: "90px 1fr 70px 60px 60px 200px", gap: 0, padding: "8px 12px", borderBottom: "1px solid #1e293b", cursor: "pointer", fontSize: 12, alignItems: "center", background: isExp ? "#111827" : "transparent", transition: "background 0.15s", borderLeft: asn.s === "Y" ? "3px solid #ef4444" : "3px solid transparent" }}
                  onMouseEnter={e => e.currentTarget.style.background = "#111827"}
                  onMouseLeave={e => { if (!isExp) e.currentTarget.style.background = "transparent"; }}
                >
                  <div style={{ fontFamily: "monospace", fontWeight: 600, color: "#06b6d4" }}>AS{asn.a}</div>
                  <div style={{ display: "flex", alignItems: "center", gap: 6, overflow: "hidden" }}>
                    <span style={{ whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>{asn.n}</span>
                    {asn.s === "Y" && <span style={{ color: "#ef4444", fontSize: 10, fontWeight: 700, flexShrink: 0 }}>⚠ SPOOF</span>}
                  </div>
                  <div><span style={{ background: color + "22", color, padding: "1px 6px", borderRadius: 3, fontSize: 10, fontWeight: 600 }}>{TYPE_LABELS[asn.t]}</span></div>
                  <div style={{ color: "#94a3b8", fontFamily: "monospace" }}>{asn.adj}</div>
                  <div style={{ color: "#94a3b8", fontFamily: "monospace" }}>{asn.r}</div>
                  <div style={{ color: "#8b5cf6", fontFamily: "monospace", fontSize: 10, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>{chain}</div>
                </div>
                {isExp && (
                  <div style={{ padding: "12px 16px 12px 24px", background: "#0a0e17", borderBottom: "1px solid #1e293b", fontSize: 12 }}>
                    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
                      <div>
                        <div style={{ color: "#64748b", marginBottom: 4 }}>UPSTREAM CHAIN (for BCP38 analysis)</div>
                        <div style={{ fontFamily: "monospace", color: "#f59e0b", fontSize: 13, fontWeight: 600, lineHeight: 1.8 }}>
                          {chain.split(" → ").map((seg, i, arr) => (
                            <span key={i}>
                              <span style={{ color: i === arr.length - 1 ? "#10b981" : "#f59e0b" }}>{seg}</span>
                              {i < arr.length - 1 && <span style={{ color: "#334155" }}> → </span>}
                            </span>
                          ))}
                        </div>
                        {up && <div style={{ marginTop: 4, color: "#94a3b8" }}>Direct upstream: <span style={{ color: "#06b6d4", fontFamily: "monospace" }}>{up}</span></div>}
                        {asn.s === "Y" && <div style={{ marginTop: 6, color: "#ef4444", fontWeight: 600 }}>⚠ This ASN has been observed allowing IP spoofing (no BCP38/uRPF filtering)</div>}
                      </div>
                      <div>
                        <div style={{ color: "#64748b", marginBottom: 4 }}>IP RANGES (announced prefixes)</div>
                        {asn.ip ? (
                          <div style={{ fontFamily: "monospace", fontSize: 11, color: "#10b981", lineHeight: 1.8 }}>
                            {asn.ip.split(", ").map((r, i) => <div key={i}>• {r}</div>)}
                          </div>
                        ) : (
                          <div style={{ color: "#64748b", fontStyle: "italic" }}>
                            {asn.r} prefix(es) announced — query bgp.he.net/AS{asn.a} for full list
                          </div>
                        )}
                        <div style={{ marginTop: 6, color: "#94a3b8", fontSize: 11 }}>
                          Adjacencies: {asn.adj} · Routes: {asn.r} · Type: {TYPE_LABELS[asn.t]}
                        </div>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
        <div style={{ marginTop: 16, fontSize: 11, color: "#64748b", textAlign: "center" }}>
          Data: bgp.he.net, RIPE NCC delegations, IPinfo, CAIDA Spoofer, OONI, Censys · {ALL_ASNS.length} ASNs with active routing · Updated Apr 2026
        </div>
      </div>
    </div>
  );
}
