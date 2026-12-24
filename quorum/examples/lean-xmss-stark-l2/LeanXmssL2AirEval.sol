// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {QuorumFp4Field as F} from "../../contracts/src/QuorumFp4Field.sol";

// forgefmt: disable-start
/// @notice Precomputed constants and verifier-key commitments for the Single-L2 leanXMSS STARK.
/// @dev Generated deterministically by `crates/lean-xmss-recursion` (`generate_c16`).
library LeanXmssL2Constants {
    bytes32 internal constant PROGRAM_ID = 0xda5398efa6b7c1a00ec7712cabf5533d69d620739d6c6d6625abba62312228bb;
    bytes32 internal constant L2_FIXED_ROOT_HI = 0xdf4eeb6f3ac7777610607df06b2db7eb08bc987dc666b64c8f364de26c794ebe;
    uint64 internal constant L2_FIXED_ROOT_LO = 0x9f47fd39ea541ba6;
    bytes32 internal constant L2_VK_PREFIX_HI = 0xadcb17387d5cfd51de7ca3ad454281de6304355cdba8435a1013bcb0fea8e053;
    uint128 internal constant L2_VK_PREFIX_LO = 0xd9aadc17014dfe104cdcb33876fc3305;
    uint256 internal constant ROOT_3 = 0xfffffffeff000001;
    uint256 internal constant ROOT_14 = 0xe0ee099310bba1e2;
    uint256 internal constant ROOT_23 = 0xea9d5a1336fbc98b;
    bytes internal constant L2_NEXT =
        hex"0000000100020003000400050006000700080009000a000b0089008a008b008c008d008e"
        hex"008f0090009a009b009c00a600a700a800ae00b400b800f300f800f9";
    bytes internal constant ROUNDS =
        hex"13dcf33aba214f4630b3b654a1da6d831fc634ada6159b56937459964dc03466edd2ef2c"
        hex"a7949924ede9affde0e22f688515b9d6bac9282d6b5c07b4e9e900d81ec66368838c8a08"
        hex"9042367d80d1fbab400283564a3c37994a00be0466bca75e7913beee58e3817ff545e885"
        hex"32237d9022f8cb87360420056f04990e247a2623fe22e87ba37c38cdd20e32c85ffe2815"
        hex"117227674048fe734e9fb7ea98a6b145e0866c232b8af08b00bbc779168849647031c0fb"
        hex"990d7116240a9e87cf35108f2e6363a5a12244b35e1c3787d1b5011c4132660e2a196e8b"
        hex"3a013b648d3d4327f79839f49888ea43fe85658ebafe1439b6889825a14240bd57845360"
        hex"5541382b4508cda8f6b63ce99c3ef35848684c910812bde23c87178cfe49638f7f722c14"
        hex"8e3f688ce885cbf5b8e110acf746a87db4b2e8973a6dabef9e714c5da3d462ec6438f903"
        hex"3d3d0c1524312f7cf1a2719923f843bb47acbf719183f11a34be9f01839062fbb9d45dbf"
        hex"24b56e7e6c2e43fae1683da61c962a72a95c63971a19bfa74adf842aa75d4316f8fbb871"
        hex"aa4ab4eb68e85b6eb2dd6aeb07a0b06b2d270380d94e0228bd282de48bdd91d3250c5278"
        hex"209c68b88bba778fb5e18cdab77f3877b296a3e808da93fa8370ecbda11a327e3f907528"
        hex"3775dad8b78095bb23c6aa843f36b9fe72ad4e5f69bc96780b10b5533f1d341f2eb7b881"
        hex"4e939e9815838818da366b3ae2a31604bc89db1e7287d5096102f411f9ef565958725c5e"
        hex"7ac1f0ab0df5856c798883e7f7bb62a8da4c961bc68be7c94882a24daf996d5d5cdaedd9"
        hex"9717f025e7daf6a56436679e6e7216f48a223d99047af267bb512e35a133ba9afbbf4409"
        hex"7671aa03f04058ebf6811e615cca84703fac7ffb9b55c7945de6469f8e05bf09808e934f"
        hex"2ea900de876307d77748fff2b38dfb896b99a676dd3b5d81ac4bb7c627cf7c13adb6ebe5"
        hex"e9e2f5ba2d33378cafa24ae31e5b73807543f8c209208814bfebb10f782e64b6bb5b93dd"
        hex"add5a48eac90b50fadd4c54c736ea4b1d58dbb86ed817fd86d5ed1a533f34ddd28686aa3"
        hex"e36b7cb9591abd3476689f36047d766678f13875a2a11112625f5b4921fd10a3f8304958"
        hex"f9b40711443b0280d2697eb8b2bde88e3493790b51731b3f11caf9dd737640237acfb8f7"
        hex"2878164e744ec4db23cefc261e00e58f422c634021dd28d906a62ddaf32a46ab5f465b5f"
        hex"bfce13201f3f7e6bf30d2e7adb5304e2ecdf4ee4abad48e9f94e82182d3950194ee52e37"
        hex"44d887c5a1341c7cac0083b22302fb26c30c834aaea3c587273bf7d3f798e24961823ec7"
        hex"962deba3e9a2cd94fffffffeffffffff000000000000000100000000000000027fffffff"
        hex"80000001000000000000000300000000000000047fffffff80000000fffffffefffffffe"
        hex"fffffffefffffffdbfffffff400000013fffffffc0000000dfffffff20000001";
}

interface ILeanXmssL2AirEval {
    function evaluate(
        bytes calldata ood,
        uint256 z,
        uint256 gamma,
        uint256 beta,
        uint256 alpha,
        uint256 publicEval
    ) external pure returns (bool);
}

/// @notice Generated OOD constraint evaluator for `LeanXmssL2Air` (`242` constraints, `Fp4`).
contract LeanXmssL2AirEval is ILeanXmssL2AirEval {
    uint256 private constant P = 0xffffffff00000001;
    uint256 private constant MASK = 0xffffffffffffffff;
    uint256 private constant OOD_BYTES = 9248;
    uint256 private constant OOD_WORDS = 289;
    uint256 private constant QUOT_START = 250;
    uint256 private constant TRACE_ROWS = 16384;
    uint256 private constant INPUTS = 411;
    uint256 private constant WORDS = 2108;
    bytes private constant CONSTANTS =
        hex"00000000000000010000000000000002409730a1895adfb683cc006a631026a200000000"
        hex"0000001701000000000000001a904aa0564c0b0a9d485f35e657fe3b0000000000000100"
        hex"249e8d97f4b1fe17a5383e6125f9d500895533f911fe8405b010697c91279896b220a84a"
        hex"b3fbc959ff202e0c18a02c2738ab9d583ec633d40c95c304cf5befbe5790283f108e01be"
        hex"000000000000200000000000040000000000000000800000000000010000000000000000"
        hex"ffffffff0000000000000007000000000001000000000000000000100000000000000008"
        hex"0000000000000080";
    bytes private constant OPS =
        hex"40cd80ea807581b740db81b8807500eb407501ba807601b940dc81bc807601bb40dd81be"
        hex"807601b840dc01c0807601ba40dd01c2807681bd40de81c4807681bf40df81c6807681c1"
        hex"40e081c8807681c340e181ca807681bc40de01cc807681be40df01ce807681c040e001d0"
        hex"807681c240e101d240cd80ee807781d440ea01d5807700ef407701d7807801d640eb01d9"
        hex"807801d840ec01db807801d540ea81dd807801d740eb81df807881da40ed01e1807881dc"
        hex"40ee01e3807881de40ef01e5807881e040f001e7807881d940ec81e9807881db40ed81eb"
        hex"807881dd40ee81ed807881df40ef81ef4006012540068126400701274007812840080129"
        hex"4008812a4009012b4009812c400a012d400a812e400b012f400b8130400c0131400c8132"
        hex"400d0133400d8134400e0135400e8136400f0137400f8138401001394010813a4011013b"
        hex"4011813c4012013d4012813e4013013f4013814040140141401481424015014340158144"
        hex"40160145401681464017014740178148401801494018814a4019014b4019814c401a014d"
        hex"401a814e401b014f401b8150401c0151401c8152401d0153401d8154401e0155401e8156"
        hex"401f0157401f8158402001594020815a4021015b4021815c4022015d4022815e4023015f"
        hex"402381604024016140248162402501634025816440260165402681664027016740278168"
        hex"402801694028816a4029016b4029816c402a016d402a816e402b016f402b8170402c0171"
        hex"402c8172402d0173402d8174402e0175402e8176402f0177402f8178403001794030817a"
        hex"4031017b4031817c4032017d4032817e4033017f40338180403401814034818240350183"
        hex"4035818440360185403681864037018740378188403801894038818a4039018b4039818c"
        hex"403a018d403a818e403b018f403b8190403c0191403c8192403d0193403d8194403e0195"
        hex"403e8196403f0197403f8198404001994040819a4090819b4090819d8057826740cd8269"
        hex"8058026840cd826b8133826a8134026c8057026a408d80ae413800c801360271800000dd"
        hex"003b0273800080dd003b8275800100dd003c0277800180dd003c8279800200dd003d027b"
        hex"800280dd003d827d4045819e8063827f40cd80c84087808b8140828240cd80e580660284"
        hex"403b008b81428286414182874041008b806d82894144028a4000008b8065828c400300c1"
        hex"8065828e40808082806d82904083819b806d82924041019b806782944041019f806c0296"
        hex"404101a0806b829840808274404102748044029b414d029c806e029d40838082413a0082"
        hex"804402a0414f82a1806e02a200000076415201a1807202a5404601a2806382a74088008c"
        hex"814082a9403b808c814282ab415502ac4041808c806d82ae415682af4000808c806582b1"
        hex"800380cb40810083806d82b4806d8108804180cf4041819b806802b8015b82b9806c02b8"
        hex"404181a3806b82bc4081027640418276804402bf415f02c0806e02c140840083413b0083"
        hex"804402c4416182c5806e02c600008077416401a4807202c9404681a5806382cb4088808d"
        hex"814082cd403c008d814282cf416702d04042008d806d82d2416882d34001008d806582d5"
        hex"800400cb40818084806d82d8806d8109804200cf804200d0016d82dc4042019b806882de"
        hex"016e82df804200d8806b82de4081827840420278804402e4417182e5806e02e640848084"
        hex"413c0084804402e9417402ea806e02eb00010078417681a6807202ee404701a7806382f0"
        hex"4089008e814082f2403c808e814282f4417982f54042808e806d82f7417b02f84001808e"
        hex"806582fa800480cb40820085806d82fd806d810a804280ca804280cf01800301804280d0"
        hex"01810303804280d1018203054042819b8069030701830308804280d8804280d74082027a"
        hex"4042827a8044030d4186030e806e030f40850085413d00858044031241888313806e0314"
        hex"00018079418b01a880720317404781a9806383194089808f8140831b403d008f8142831d"
        hex"418e031e4043008f806d8320418f83214002008f80658323800500cb40828086806d8326"
        hex"806d810b804300ca804300cf0194832a804300d00195832c804300d10196832e804300d2"
        hex"019783304043019b8069833201988333804300d8804300d74082827c4043027c80440338"
        hex"419b8339806e033a40858086413e00868044033d419e033e806e033f0002007a41a081aa"
        hex"80720342404801ab80638344408a009081408346403d80908142834841a3834940438090"
        hex"806d834b41a5034c400280908065834e800580cb40830087806d8351806d810c804380ca"
        hex"804380cf01aa0355804380d001ab0357804380d101ac0359804380d201ad035b804380d3"
        hex"01ae035d4043819b806a035f01af0360804380d8804380d74083027e4043827e80440365"
        hex"41b20366806e036740860087413f00878044036a41b4836b806e036c0002807b41b701ac"
        hex"8072036f4080807641b88082806683724081007741ba0083806683754081807841bb8084"
        hex"806683784082007941bd00858066837b4082807a41be80868066837e4083007b41c00087"
        hex"806683814083807c806683834084007d806683854084807e806683874085007f80668389"
        hex"408580808066838b408600818066838d809181238091838f81c803908041012300418392"
        hex"809183930042039480918395004283968091839700430398809183990043839a807c826a"
        hex"409000f9807c839101cd839e41cf80f9806483a041ce83a1807c839001ca83a341d200f9"
        hex"806503a541d103a68092026c01d383a840cd8088804403aa804480e740868089804400e8"
        hex"01d683ae806e03af406f00df804483b1404500e9806f03b34060819b804403b500cd83b6"
        hex"804503b7408703b8806e03b9803c80ad41dd819b806b03bcc05581ad005503bec05601ae"
        hex"01df83c0408680aa41e103be806c03c3403b0089c04501af41e283c6c1e081b041e383c8"
        hex"806c83c94087008a806c83cb41e081b1805683cd41e7019b806c83cf404500aa806d03d1"
        hex"804880948048809580488096804880b28049009401ea03d78049009501ea83d980490096"
        hex"01eb03db804900b2c1ee81b201e983de8049809401ed03e08049809501ee03e280498096"
        hex"c1f201b201ef83e5804980b2c1f381b201ec03e8804a00b101f183ea804a80b1c1f601b2"
        hex"01f303ed804b00b1c1f781b201f483f0805880b2c1f901b201f083f38048809780488098"
        hex"80488099804880b38049009701fb03f98049009801fb83fb8049009901fc03fd804900b3"
        hex"c1ff81b201fa84008049809701fe04028049809801ff040480498099c20301b202008407"
        hex"804980b3c20481b201fd040a804b80b10202840c804c00b1c20701b20204040f804c80b1"
        hex"c20881b202058412805880b3c20a01b2020184158048809a8049009a8049809a804d00b1"
        hex"8048809b020c041b8049009b020c841d8049809b020d041f804d80b1c21081b2020b8422"
        hex"8048809c020f04248049009c021004268049809cc21401b202118429804e00b1c21581b2"
        hex"020e042c804880b40213842e804900b4c21801b202150431804980b4c21981b202168434"
        hex"805880b4c21b01b202128437004a0432004a8435004b04380059042f4048809440490095"
        hex"40498096405880b2804d043d804d043e804d043f804d0440804d843d02210445804d843e"
        hex"02218447804d843f02220449804d8440c22581b20220844c804e043d0224044e804e043e"
        hex"02250450804e043fc22901b202268453804e0440c22a81b202230456805a043d02288458"
        hex"805a043ec22d01b2022a045b805a043fc22e81b2022b845e805a0440c23001b202278461"
        hex"804a009a804a809a804b009a804d00b2804a009b02320467804a809b02328469804b009b"
        hex"0233046b804d80b2c23681b20231846e804a009c02350470804a809c02360472804b009c"
        hex"c23a01b202378475804e00b2c23b81b202340478804a00b40239847a804a80b4c23e01b2"
        hex"023b047d804b00b4c23f81b2023c8480805900b4c24101b2023884830049847e804a0485"
        hex"804a8485804b048580590485804a04810243848a804a84810244048c804b04810244848e"
        hex"80590481c24801b202430491804a048402468493804a848402478495804b0484c24b81b2"
        hex"0249049880590484c24d01b20245849b804a047b024b049d804a847bc24f81b2024c84a0"
        hex"804b047bc25101b2024e04a38059047bc25281b2024a04a6004904a1804a04a8804a84a8"
        hex"804b04a8805904a8804a04a4025504ad804a84a4025584af804b04a4025604b1805904a4"
        hex"c25981b2025484b4804a04a7025804b6804a84a7025904b8804b04a7c25d01b2025a84bb"
        hex"805904a7c25e81b2025704be804a049e025c84c0804a849ec26101b2025e04c3804b049e"
        hex"c26281b2025f84c68059049ec26401b2025b84c9004884c40049047e804a04cc804a84cc"
        hex"804b04cc805904cc024504ce024604cf024704d0024884cd024984d2024a84d3024c04d4"
        hex"024d84d1024e84d6025004d7025184d8025304d5004884da00e501cc40488091805f84df"
        hex"004884e080e704e140490092805f84e3004904e480e804e5027104e640498093805f84e8"
        hex"004984e980e904ea027384eb805f81c50048809480e384ee027684ef80e4843d027804f1"
        hex"80e583ee027904f3804881cf805f84f5027a04f6004d03ee80e984f8027b84f980e20439"
        hex"027d04fb80e304cb027e04fd80e404dd027f04ff805f845c0277050180e5050202800503"
        hex"4048845c80e60505028205060276050740cd81cd428481d1804b850a428585084208019b"
        hex"80e6850d0286050e80e8843d02878510408a8097404d0097826f051342890514804900bf"
        hex"80e70516804980bf80e80518028b8519804a00bf80e9051b028d051c0049009580e3851e"
        hex"80e4843e028f852080e583f102908522804901cf805f852402918525004d83f180e98527"
        hex"0293052880e2043a0294852a80e304c70295852c80e404db0296852e805f845f028f0530"
        hex"80e50531029785324049045f80e6053402998535028e8536804c050a429c053780e68413"
        hex"029c853a80e8843e029d853c408b0098404d8098826f053f429f054080e7051880e8051b"
        hex"02a10543804a80bf80e9054502a205460049809680e3854880e4843f02a4854a80e583f4"
        hex"02a5854c804981cf805f854e02a6854f004e03f480e9855102a8055280e2043b02a98554"
        hex"80e304ca02aa855680e404dc02ab8558805f846202a4055a80e5055b02ac855c40498462"
        hex"80e6055e02ae855f02a38560804c850a42b1056180e6841602b1856480e8843f02b28566"
        hex"408b8099404e0099826f056942b4056a80e7051b80e8054502b6056d804b00bf80e9056f"
        hex"02b70570005880b280e3857280e4844002b9857480e583eb02ba8576805881cf805f8578"
        hex"02bb8579005a03eb80e9857b02bd057c80e2043c02be857e80e304c102bf858080e404d9"
        hex"02c08582805f845902b9058480e5058502c185864058845980e6058802c3858902b8858a"
        hex"8059850a42c6058b80e6840d02c6858e80e8844002c78590408e00b3405a00b3826f0593"
        hex"42c90594804e80a0804e80a1804e80a2804e80b6804f00a002cb859a804f00a102cc059c"
        hex"804f00a202cc859e804f00b6c2d001b202cb05a1804f80a002ce85a3804f80a102cf85a5"
        hex"804f80a2c2d381b202d105a8804f80b6c2d501b202cd85ab805000b502d305ad805080b5"
        hex"c2d781b202d485b0805100b5c2d901b202d605b3805a80b6c2da81b202d205b6804e80a3"
        hex"804e80a4804e80a5804e80b7804f00a302dc85bc804f00a402dd05be804f00a502dd85c0"
        hex"804f00b7c2e101b202dc05c3804f80a302df85c5804f80a402e085c7804f80a5c2e481b2"
        hex"02e205ca804f80b7c2e601b202de85cd805180b502e405cf805200b5c2e881b202e585d2"
        hex"805280b5c2ea01b202e705d5805a80b7c2eb81b202e305d8804e80a6804f00a6804f80a6"
        hex"805300b5804e80a702ed85de804f00a702ee05e0804f80a702ee85e2805380b5c2f201b2"
        hex"02ed05e5804e80a802f085e7804f00a802f185e9804f80a8c2f581b202f305ec805400b5"
        hex"c2f701b202ef85ef804e80b802f505f1804f00b8c2f981b202f685f4804f80b8c2fb01b2"
        hex"02f805f7805a80b8c2fc81b202f405fa005005f5005085f8005105fb005b05f2404e80a0"
        hex"404f00a1404f80a2405a80b6805306008053060180530602805306038053860003028608"
        hex"805386010303060a805386020303860c80538603c30701b20302060f8054060003058611"
        hex"805406010306861380540602c30a81b20308061680540603c30c01b203048619805c0600"
        hex"030a061b805c0601c30e81b2030b861e805c0602c31001b2030d0621805c0603c31181b2"
        hex"03090624805000a6805080a6805100a6805300b6805000a70313862a805080a70314062c"
        hex"805100a70314862e805380b6c31801b203130631805000a803168633805080a803178635"
        hex"805100a8c31b81b203190638805400b6c31d01b20315863b805000b8031b063d805080b8"
        hex"c31f81b2031c8640805100b8c32101b2031e0643805b00b8c32281b2031a0646004f8641"
        hex"805006488050864880510648805b0648805006440325064d805086440325864f80510644"
        hex"03260651805b0644c32981b2032486548050064703280656805086470329065880510647"
        hex"c32d01b2032a865b805b0647c32e81b20327065e8050063e032c86608050863ec33101b2"
        hex"032e06638051063ec33281b2032f8666805b063ec33401b2032b8669004f06648050066b"
        hex"8050866b8051066b805b066b805006670336867080508667033706728051066703378674"
        hex"805b0667c33b01b2033606778050066a033986798050866a033a867b8051066ac33e81b2"
        hex"033c067e805b066ac34001b20338868180500661033e068380508661c34281b2033f8686"
        hex"80510661c34401b203410689805b0661c34581b2033d068c004e8687004f06418050068f"
        hex"8050868f8051068f805b068f032686910327869203288693032a0690032b0695032c0696"
        hex"032d8697032f0694033006990331869a0333069b03348698004e869d00f381e9404e809d"
        hex"806006a2004e86a380f586a4404f009e806006a6004f06a780f686a8035286a9404f809f"
        hex"806006ab004f86ac80f786ad035506ae806001e2004e80a080f206b1035806b280f30600"
        hex"035986b480f405b1035a86b6804e81ec806006b8035b86b9005305b180f806bb035d06bc"
        hex"80f085fc035e86be80f1868e035f86c080f286a0036086c28060061f035886c480f386c5"
        hex"036186c6404e861f80f486c8036386c9035786ca40cd81ea436601ee805186cd436706cb"
        hex"42e9819b80f506d0036786d180f70600036906d3408c00a3405300a3835086d6436a86d7"
        hex"804f00c080f586d9804f80c080f686db036d06dc805000c080f786de036e86df004f00a1"
        hex"80f206e180f30601037106e380f405b4037206e5804f01ec806006e7037306e8005385b4"
        hex"80f806ea037486eb80f085fd037606ed80f1868a037706ef80f2869e037806f180600622"
        hex"037086f380f386f4037906f5404f062280f486f7037b06f8037006f9805206cd437d86fa"
        hex"80f505d6037e06fd80f70601037f06ff408c80a4405380a4835087024380870380f586db"
        hex"80f686de03828706805080c080f7870803838709004f80a280f2070b80f306020386070d"
        hex"80f405b70387070f804f81ec8060071103880712005405b780f807140389871580f085fe"
        hex"038b071780f1868d038c071980f2869f038d071b806006250385871d80f3871e038e071f"
        hex"404f862580f487210390072203850723805286cd4392872480f505d90393072780f70602"
        hex"03940729408d00a5405400a58350872c4395872d80f586de80f6870803978730805100c0"
        hex"80f7873203988733005a80b680f2073580f30603039b073780f405ae039c0739805a81ec"
        hex"8060073b039d073c005c05ae80f8073e039e873f80f085ff03a0074180f1868403a10743"
        hex"80f2869c03a207458060061c039a874780f3874803a30749405a861c80f4874b03a5074c"
        hex"039a074d805b86cd43a7874e80f505d003a8075180f7060303a90753408e80b7405c00b7"
        hex"8350875643aa87578091839080918759c05701b300cd875b8091875c0091075d00e701d0"
        hex"00e9075f00e681cf03b00761805f876043b1076340e2819bc09181b08061076603af0767"
        hex"8048838f03b407698049039003b5076b8049875903b6076d8058875a03b7076f00e28764"
        hex"43b8819b8061876603af0773804a038f03ba0775804a839003bb0777804b075903bc0779"
        hex"8059075a03bd077b006300c600cd877d83b3077e03af077f804b838f03c00781804c0390"
        hex"03c10783804c875903c207858059875a03c3078700f581ed00f7878900f501ec03c5078b"
        hex"8060078a43c6078d40f1019b8062076603af0790804e838f03c88792804f039003c98794"
        hex"804f875903ca8796805a875a03cb879800f1078e43cd019b8062876603af079c8050038f"
        hex"03ce879e8050839003cf87a08051075903d087a2805b075a03d187a400ce077d83b307a6"
        hex"03af07a78051838f03d407a98052039003d507ab8052875903d607ad805b875a03d707af"
        hex"804100ce807182a403d887b2804180ce807182c803da07b5804200ce807182ed03db87b8"
        hex"803c80d5804280ce8071831603dd87bc804300ce8071834103df07bf804380ce8071836e"
        hex"03e087c2803b00d503d987c4804580e003de87c6804700e103e387c8805500e603e487ca"
        hex"803b80d503db07cc804600e003e007ce804780e103e787d0805580e603e887d2803c00d5"
        hex"03dc87d4804680e003e187d6804800e103eb87d8805600e603ec87da804400dc03e287dc"
        hex"804480d903ee87de804480df03e587e08071010e03f087e2c06d01b4805507e403f187e5"
        hex"c06c01b5805587e703e987e8805580da03f487eac06c81b6805607ec03ed87ed805600da"
        hex"03f707ef805d876603af07f181c787df03f907f381c807cd03fa07f583ac87d503fb07f7"
        hex"83ad07ba03fc07f9805e076603af07fb81c787e603fe07fd81c807eb03ff07ff83ac87f0"
        hex"040008010079019c80918803009108040055019c80918806009108070055819c80918809"
        hex"0091080a0056019c8091880c0091080d807a077083be080f83b2877c4408081183b80772"
        hex"44090813807a878883cc8815805c8799440b081783c4078f440c0819007a00f5807b07a5"
        hex"83d8081c83cd87b0440e881e805d07a5440f8820007b081b807b87fa84010823805e8802"
        hex"44120825805f07fa44130827007b8822408f00f344150829408f80f88402882c8404082d"
        hex"8405882e8407082f805488088405883184070832441808338404080b8405880e041a8836"
        hex"8404080e041b883884028839041a083a";
    bytes private constant OUTPUTS =
        hex"01f101f201f301f401f501f601f701f801f901fa01fb01fc01fd01fe01ff020002010202"
        hex"0203020402050206020702080209020a020b020c020d020e020f02100211021202130214"
        hex"02150216021702180219021a021b021c021d021e021f0220022102220223022402250226"
        hex"022702280229022a022b022c022d022e022f023002310232023302340235023602370238"
        hex"0239023a023b023c023d023e023f0240024102420243024402450246024702480249024a"
        hex"024b024c024d024e024f0250025102520253025402550256025702580259025a025b025c"
        hex"025d025e025f0260026102620263026402650266026d026e026f02720280028b028d028f"
        hex"02910293029502970299029e02a302a602a802b002b202b302b502b602ba02bb02bd02c2"
        hex"02c702ca02cc02d402d602d702d902da02e002e102e202e702ec02ef02f102f902fb02fc"
        hex"02fe02ff0309030a030b031003150318031a03220324032503270328033403350336033b"
        hex"034003430345034d034f0350035203530361036203630368036d0370037303760379037c"
        hex"037f0382038403860388038a038c038e039c03a903ab03ac03b003b203b403ba03bd03c4"
        hex"03ca03cc03d003d205110515053d05410567056b0591059506d406d807000704072a072e"
        hex"075407580814081a08210828082b083b";

    function evaluate(
        bytes calldata ood,
        uint256 z,
        uint256 gamma,
        uint256 beta,
        uint256 alpha,
        uint256 publicEval
    ) external pure override returns (bool) {
        if (ood.length != OOD_BYTES || uint64(z) == 0) return false;
        if (
            !_canonicalWords(ood) || !F.isCanonical(z) || !F.isCanonical(gamma)
                || !F.isCanonical(beta) || !F.isCanonical(alpha) || !F.isCanonical(publicEval)
        ) {
            return false;
        }
        uint256[] memory r = new uint256[](WORDS);
        assembly ("memory-safe") {
            calldatacopy(add(r, 32), ood.offset, OOD_BYTES)
        }
        r[OOD_WORDS] = z;
        r[OOD_WORDS + 1] = gamma;
        r[OOD_WORDS + 2] = beta;
        r[OOD_WORDS + 3] = publicEval;
        _poseidon(r);
        uint256 lhs = _runVm(r, alpha);
        uint256 rhs = _quotient7(r, QUOT_START, z, TRACE_ROWS);
        return lhs == rhs;
    }

    function _canonicalWords(bytes calldata slice) private pure returns (bool ok) {
        if ((slice.length & 7) != 0) return false;
        assembly ("memory-safe") {
            ok := 1
            let end := add(slice.offset, slice.length)
            for { let ptr := slice.offset } lt(ptr, end) { ptr := add(ptr, 8) } {
                if iszero(lt(shr(192, calldataload(ptr)), P)) {
                    ok := 0
                    break
                }
            }
        }
    }

    function _quotient7(uint256[] memory r, uint256 start, uint256 z, uint256 n)
        private
        pure
        returns (uint256 q)
    {
        uint256 zn = F.pow(z, n);
        for (uint256 i = 7; i != 0;) {
            --i;
            q = F.add(F.mul(q, zn), r[start + i]);
        }
        return F.mul(q, F.sub(zn, F.ONE));
    }

    function _poseidon(uint256[] memory r) private pure {
        uint256[12] memory s;
        bytes memory rounds = LeanXmssL2Constants.ROUNDS;
        uint256 rc;
        assembly ("memory-safe") {
            rc := add(rounds, 32)
            mcopy(s, add(r, 32), 384)
        }
        _mix(s);
        uint256 dst = OOD_WORDS + 4;
        uint256 tap = 12;
        unchecked {
            for (uint256 i; i < 30; ++i) {
                if (i < 4 || i >= 26) {
                    for (uint256 k; k < 12; ++k) {
                        s[k] = _seventh(s[k], rc);
                        rc += 8;
                    }
                    _mix(s);
                    assembly ("memory-safe") {
                        mcopy(add(add(r, 32), shl(5, dst)), s, 384)
                        mcopy(s, add(add(r, 32), shl(5, tap)), 384)
                    }
                    dst += 12;
                    tap += 12;
                } else {
                    r[dst++] = _seventh(s[0], rc);
                    rc += 8;
                    s[0] = r[tap++];
                    _partialRound(s, rounds);
                }
            }
        }
    }

    function _seventh(uint256 x, uint256 rc) private pure returns (uint256) {
        assembly ("memory-safe") {
            let a := addmod(shr(192, x), shr(192, mload(rc)), P)
            x := or(shl(192, a), shr(64, shl(64, x)))
        }
        uint256 y = F.mul(F.square(x), x);
        return F.mul(F.square(y), x);
    }

    function _mix(uint256[12] memory s) private pure {
        assembly ("memory-safe") {
            function quad(p) {
                let a := mload(p)
                let b := mload(add(p, 32))
                let c := mload(add(p, 64))
                let d := mload(add(p, 96))
                let t := add(add(a, b), add(c, d))
                mstore(p, add(t, add(a, shl(1, b))))
                mstore(add(p, 32), add(t, add(b, shl(1, c))))
                mstore(add(p, 64), add(t, add(c, shl(1, d))))
                mstore(add(p, 96), add(t, add(d, shl(1, a))))
            }
            function column(p) {
                let a := mload(p)
                let b := mload(add(p, 128))
                let c := mload(add(p, 256))
                let t := add(add(a, b), c)
                mstore(p, add(t, a))
                mstore(add(p, 128), add(t, b))
                mstore(add(p, 256), add(t, c))
            }
            function mix12(p) {
                quad(p)
                quad(add(p, 128))
                quad(add(p, 256))
                column(p)
                column(add(p, 32))
                column(add(p, 64))
                column(add(p, 96))
            }
            let lanes := 0xffffffffffffffff0000000000000000ffffffffffffffff
            let p := mload(64)
            for { let i := 0 } lt(i, 384) { i := add(i, 32) } {
                let x := mload(add(s, i))
                mstore(add(p, i), and(x, lanes))
                mstore(add(add(p, 384), i), and(shr(64, x), lanes))
            }
            mix12(p)
            mix12(add(p, 384))
            for { let i := 0 } lt(i, 384) { i := add(i, 32) } {
                let x := mload(add(p, i))
                let y := mload(add(add(p, 384), i))
                let low := 0xffffffffffffffffffffffffffffffff
                mstore(
                    add(s, i),
                    or(
                        or(shl(192, mod(shr(128, y), P)), shl(128, mod(shr(128, x), P))),
                        or(shl(64, mod(and(y, low), P)), mod(and(x, low), P))
                    )
                )
            }
        }
    }

    function _partialRound(uint256[12] memory s, bytes memory rounds) private pure {
        assembly ("memory-safe") {
            let lanes := 0xffffffffffffffff0000000000000000ffffffffffffffff
            let lo := 0
            let hi := 0
            let end := add(s, 384)
            for { let p := s } lt(p, end) { p := add(p, 32) } {
                let x := mload(p)
                lo := add(lo, and(x, lanes))
                hi := add(hi, and(shr(64, x), lanes))
            }
            let a := shr(128, hi)
            let b := shr(128, lo)
            let c := and(hi, 0xffffffffffffffffffffffffffffffff)
            let d := and(lo, 0xffffffffffffffffffffffffffffffff)
            let rc := add(rounds, 976)
            for { let p := s } lt(p, end) { p := add(p, 32) } {
                let t := shr(192, mload(rc))
                rc := add(rc, 8)
                let x := mload(p)
                let v := shl(192, mod(add(a, mul(t, shr(192, x))), P))
                v := or(v, shl(128, mod(add(b, mul(t, and(shr(128, x), MASK))), P)))
                v := or(v, shl(64, mod(add(c, mul(t, and(shr(64, x), MASK))), P)))
                mstore(p, or(v, mod(add(d, mul(t, and(x, MASK))), P)))
            }
        }
    }

    function _runVm(uint256[] memory r, uint256 alpha) private pure returns (uint256 sum) {
        bytes memory constants = CONSTANTS;
        bytes memory ops = OPS;
        bytes memory outputs = OUTPUTS;
        uint256 inputs = INPUTS;
        assembly ("memory-safe") {
            function times(x, y) -> v {
                let a := shr(192, x)
                let b := and(shr(128, x), MASK)
                let c := and(shr(64, x), MASK)
                let d := and(x, MASK)
                let e := shr(192, y)
                let f := and(shr(128, y), MASK)
                let g := and(shr(64, y), MASK)
                let h := and(y, MASK)
                v := shl(192, mod(add(mul(a, e), mul(7, add(add(mul(b, h), mul(c, g)), mul(d, f)))), P))
                v := or(v, shl(128, mod(add(add(mul(a, f), mul(b, e)), mul(7, add(mul(c, h), mul(d, g)))), P)))
                v := or(v, shl(64, mod(add(add(mul(a, g), mul(b, f)), add(mul(c, e), mul(7, mul(d, h)))), P)))
                v := or(v, mod(add(add(mul(a, h), mul(b, g)), add(mul(c, f), mul(d, e))), P))
            }
            function plus(x, y) -> v {
                v := shl(192, addmod(shr(192, x), shr(192, y), P))
                v := or(v, shl(128, addmod(and(shr(128, x), MASK), and(shr(128, y), MASK), P)))
                v := or(v, shl(64, addmod(and(shr(64, x), MASK), and(shr(64, y), MASK), P)))
                v := or(v, addmod(and(x, MASK), and(y, MASK), P))
            }
            let base := add(r, 32)
            let dst := add(base, shl(5, inputs))
            for {
                let k := constants
                let end := add(k, mload(k))
            } lt(k, end) { dst := add(dst, 32) } {
                k := add(k, 8)
                mstore(dst, shl(192, mload(k)))
            }
            for {
                let code := ops
                let end := add(code, mload(code))
            } lt(code, end) { dst := add(dst, 32) } {
                code := add(code, 4)
                let op := mload(code)
                let x := mload(add(base, and(shr(10, op), 0xfffe0)))
                let y := mload(add(base, shl(5, and(op, 0x7fff))))
                switch and(shr(30, op), 3)
                case 0 { mstore(dst, plus(x, y)) }
                case 2 { mstore(dst, times(x, y)) }
                case 1 {
                    mstore(dst, plus(x, sub(0xffffffff00000001ffffffff00000001ffffffff00000001ffffffff00000001, y)))
                }
                default {
                    let t := shr(192, y)
                    let v := shl(192, mulmod(shr(192, x), t, P))
                    v := or(v, shl(128, mulmod(and(shr(128, x), MASK), t, P)))
                    v := or(v, shl(64, mulmod(and(shr(64, x), MASK), t, P)))
                    mstore(dst, or(v, mulmod(and(x, MASK), t, P)))
                }
            }
            for { let i := add(outputs, mload(outputs)) } gt(i, outputs) { i := sub(i, 2) } {
                let ptr := add(base, shl(5, and(mload(i), 0xffff)))
                sum := plus(times(sum, alpha), mload(ptr))
            }
        }
    }
}
// forgefmt: disable-end
