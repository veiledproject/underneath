//! What lyrebird, the Tor Project's obfs4, computes from fixed inputs,
//! recorded from its own functions. Bytes are in hexadecimal.

/// A representative, and the public key it stands for.
pub(super) const MAPPED: &[(&str, &str)] = &[
    (
        "83b51f24f7459a5cc0ceb32033fe9480836ba0f073f8034c3cd6e6d84a48e6f3",
        "2f75c83f2b4873e3b7417b654e1d101ac2a7b44dfec47b1cfbf587d2de1aec1a",
    ),
    (
        "4efc74b908ad05ee1d2269c9991faf8a534d1898bc3beeeb9b3871da659597ec",
        "b6dcb56acd7bf0a7bcc5065101a30a3e2532356e68111406b7cd2b71eeabb92b",
    ),
    (
        "8923979ac156c8685b147e898b1a861006f7a63e69767c965966ca56e9209f34",
        "a2a05c3a826dd2da2968a2d75e50e2049adc515fc7fde5fd31aef0e0751f7c7b",
    ),
    (
        "9ee5d53cc6c300dc19869ec700249c874327a18af16e601f6255cfa82bbdcf47",
        "53c29407c35e4662a949a93125c48d62a370d9aa39c3414d758214b442fec260",
    ),
    (
        "941b780a9199189307d7a4d281b6a109dee7108a85c509c5981ae1f664bcfcf4",
        "773e138819917b44c46d199a9b2766ca5c12a0e8d6aa7251193fd79d432de05d",
    ),
    (
        "098025d805655e0ab2d7115870272c8ad8d62f4a23d41ba381c095c497e4d68a",
        "a3508d76261d5016ce459214802f9993afa2b54a41a0cc699eee8a12bc93d231",
    ),
    (
        "4cc7d635248d7ca81fc9e64fd88e5c8a09399f824daf11ef454642fe88180051",
        "9e89e333e3b0b07b63b1960def2ae68219c11d94c63cf92aabd95eea52523872",
    ),
    (
        "c314794261d36e012e7bf41d67de46196efc7fac70faf60efef116f652eeed73",
        "7d189652e4eadfb36dffe03a64c26dc29610ddad8ef9b2c0ad5bbb36ba334934",
    ),
    (
        "3c9009db894bb3f3f1c4bc5c5afbcdb385966500e08b9e6e7be4e2317d2143d2",
        "ffb0a28da89908893a75b8a0fa8b12fc6d3cb8b1676bee7b8e1ecc4796b4bb03",
    ),
    (
        "0335323eb01301b2586ee8b3b60a1a09b089d524479d9188262e7f2b27ab0a7a",
        "19d781e1446c993181620d05fd7aeee8577030cd433e467d07f130264e93db6d",
    ),
    (
        "8c028439e75181f4e11a633afe6a39614257b02192a22570f31d935f375271cf",
        "2d49191b40f30ac7657a17f34083675c2cd4e216d83517b3d3bbcc2ff8761c4d",
    ),
    (
        "79c1763ca83287a11ecd5af4d24b9d76c99f2fd99a866b0dc526bc16b8306a2e",
        "8f95642987899f252707225d92c159052c823e21447f5d968905005f3d9cfd11",
    ),
    (
        "d03bd9512908ee5b1fef94a5099870a3c99572baaac1649750f2dbe5114cf85b",
        "f496b240e0932a8443774de999b5f674ce7527a502133c6c4118389b7f11c33a",
    ),
    (
        "db19a29643bfe1aab3d909906feb988ef68170cae295428035753fb335b4d13b",
        "e580316f56524491dd80579d1ba6f81dfd9f8ff689be7b6257d14de08aeb5729",
    ),
    (
        "e038ca926cdb06c927a3920294e15858ec350cd1d4c80cf9d1dd5e0ddb6716c3",
        "f37a23e53badf528de6a26b9c67b1f562366176326ee2f315ed9a58c60811f05",
    ),
    (
        "065e1aca071e00ffbc74155b16d61062500a5486044a82eaa908cd6c5ddc3315",
        "6cc3573f31e60c870bb3eac33d23fe29ee61b3f346295c7872d8cec1c10d624a",
    ),
    (
        "0f4a160604180e6ff8fc2514d70f284386017a162d9e95eeaa30ec8e3c11d569",
        "15e6bb566ae90a3a91f23e5434ed94e62714cf7cde39038cc7ed19f30ff78628",
    ),
    (
        "e6aec31b4b07dd71651faabda67557f7bf05658059e4480cdc0e8dc7ea067aff",
        "cec377d908210491cf82bf0aa7cb4aa2b471c0f20b370515f32d835b95bdff42",
    ),
    (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
    ),
    (
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "80e5132b658f7f451b2b658f7f451b2b658f7f451b2b658f7f451b2b658f7f45",
    ),
    (
        "dcac7852e45fe1239e7a0a3d1a1615ff260fa3fdb31db9312ac1fbd2d945d8f1",
        "ec5ec0a11552689d03d8f2abaff9501872d7effa3474f227bdfbd54c15b9f34d",
    ),
    (
        "e2aa60e885febb9385442d821c53ac5fa359c34a02a3c3e02a81d9a6c6db15b1",
        "7db8e5eb67b13b57a582d380dbb929cabe55236306cfe3a7d19596ff7f9a846b",
    ),
    (
        "0877c6f75f47f751f66aaae6499cfbce6fda58a51af96aafeb44792a7b85d52d",
        "ed2ddd1bf68133e2d0d91aa297dc790c817a54896d931d8578c0077081ba2756",
    ),
    (
        "a7558a963f385dca4fa2fd6668a030f557c6ed92fd21f2264d8efba3039cc3e3",
        "15cf03052e58ca63d3d4887b4068466b6b7774f6a7c83573915c5023b44d1e19",
    ),
    (
        "6b8587f728829ec4c04ff420d0a39aae2129e7348eca3d476e7a52ecd2e6f540",
        "fe16bed9db0ae43e6685d9707a8b1489929be7b1f8bcd0d1fedce863d415b661",
    ),
    (
        "e9b3fdec677db7d55947b674f74ba21af46e6e672015be2e740c8b7f40f5049c",
        "454b0cf878e75abbf4dec7635671a11fce527c3e11217b6edc3d762778b13c44",
    ),
];

/// The bridge's identity key.
pub(super) const IDENTITY: &str =
    "d7ac84f5d85d60ef9ceebd93438006840051e19e8d70899ef255192aea65fc73";

/// The bridge's node ID.
pub(super) const NODE: &str = "53689746089dbedf89b89b3c6e5c49ac03741885";

/// The client's secret in one handshake.
pub(super) const SECRET: &str = "a4ce65197dfcf8f020d61bc36dbb90ce9e91a4db542053304a07d5171bd2fd45";

/// Its representative.
pub(super) const REPRESENTATIVE: &str =
    "0f4a160604180e6ff8fc2514d70f284386017a162d9e95eeaa30ec8e3c11d569";

/// The hour of the handshake.
pub(super) const HOUR: &str = "489012";

/// The client's request, with 85 bytes of padding.
pub(super) const REQUEST: &str = "0f4a160604180e6ff8fc2514d70f284386017a162d9e95eeaa30ec8e3c11d569cfab8ec2a10785ddd872d8609146c6f18f150786a7a0e49a600e12a60b5a983526a41792ad103659052ebc4d72c01653321d74e5dda479d7de6851789237a76bad9fdae12b5fb4a9ebaf56dd06645700d00f843caf81067b5dd5dcb32c763b8634a77092a0661f9ac4226d86860db5fcd36590c697";

/// The bridge's answer.
pub(super) const ANSWER: &str = "e6aec31b4b07dd71651faabda67557f7bf05658059e4480cdc0e8dc7ea067affa7f27450d84e16fe51f00a02260c904b13aab88cc38b140dc927fcd9deaf852762348af5cc47934fb158c5f8266ab45e437b782a553987d6683b4bb8cfaa1aff8569020357edaf60480f939fecaaf26255ff1c10bd88384700f8379ea9576dd8b9baef5f8345f29157326b8d9fdff267beb54f662f687405ff6b47800f0e5049b9377cbd2d092f902ddc565d6894dbd89e0d1f3cd00fc246e184807267e003b1599f5bf7";

/// The keys that both derive: those of the client's frames, then those of
/// the bridge's.
pub(super) const MATERIAL: &str = "14cac456834a437c67dbe1a81dda82cc05db9d69ab5e5e9728076638cf8612399d4a986ace750a6530117eec0cc5bd1471d70899c331d6ef8b765ab4113f824c5ead8dbbe937953c98ae946b9984be86c41bbff4198b95554efff6f47e7cae03d26c8864df38fd84b1080ebbb86d3b1726c37308ca39a213fad1055a87d1adeb9013cf741b16cfa6224477441d8fd56e";

/// The contents of frames, and each frame, sealed one after another by the
/// client.
pub(super) const FRAMES: &[(&str, &str)] = &[
    ("", "bbe43986fd329e4b0336387b2761c14e6b1c"),
    (
        "00000568656c6c6f",
        "a9fc0d2c672a134cd8b7af5e0b69ac92b724c40b1d84fda05a44",
    ),
    (
        "013dd89a1cc0ef049aec8e436db1240bfdafc8cc0bfaa0f511bb6f1b939e2f7a1fd181ffd701c0d60a19aebcdb2acf45ae843a7d84848f5b8e2dc39a3e2a97ff",
        "348f27fe1c5e49cc5ba0a7d2e0699a07996f240f958ea49b9fdaa7f3f8d610913909f1ee3c2f0579bcfa4966b4bee0fdc8a99395bd3e519a95ef2bca13d58625659b30a18c5618d3532fd60219e4a682d519",
    ),
    (
        "a548c47e3ea72756df01037850c405918bada3e8374ae06bb589cf3ac2e1880a1a5829039b06856d3a14ee7dd72d05ad232bf3a844c4866ff52f9dd58a6a36fdc21dbc2710bb83f44c9527db5ca2ca48ada0e14d6692333b6860391875c7484c77f6576cc3caa9d47601a97ef1bbcb8193c0f126caf8086c6356f2738510b0f0825f8d28c5621c60438b3ff6b48bf5890f84f38acedbe68cfef1db84ede66c903c9f987aa873fd9d77fb2b7e1031204e7542535a3b88630d25d6c2d152c52bd16a0b3bfbc299e723",
        "dec710a154a026995e5b165386d941d28646beb2eee460d86deb2c31508c2337c1d262618a50734edccf2fc578a14a360d319cae22912bdad1643426a16423049cc5ecf62cc96950b4991af8ec6e45b070e3c0e69b9f3fdb84f0080c664fac47e38388c79192d07f89a224343c9c4f95b2b3d1b8e6773a135134b34505f1b272377b057389006fd0cb329b4a03d37b48288b076893e430d109d30e006fec3009df9fa0403e3079a97d106c3cc873d90e51abda40b2a30966eace385cd61d89c06bbffdf0d5b42eb0825a48f706dc6b4c845ad52f8a8b8104dc0b",
    ),
    ("01", "cc7facc2bb0e5eb8891c12a47ad9a7f9de55b1"),
];

/// A seed, the highest value, and the values of the distribution with their
/// weights as the bits of a float.
pub(super) type Drawn = (&'static str, u16, &'static [(u16, u64)]);

pub(super) const DISTRIBUTIONS: &[Drawn] = &[
    (
        "55f02fec320c90030783c20f655509ab61183a5c9a437c99",
        1448,
        &[
            (588, 0x3fd0_4611_74f6_1f8b),
            (1196, 0x3fe0_26d3_f76f_67db),
            (874, 0x3fe8_0f0e_b1c6_e058),
            (1169, 0x3fde_8633_a9ff_3abd),
            (966, 0x3fd1_fb0f_a831_5c47),
            (953, 0x3fe6_0736_715d_39e2),
            (664, 0x3fe6_bf34_b6f0_9214),
            (100, 0x3fc1_624d_3ecc_6a82),
            (460, 0x3fdb_4207_4b5b_a274),
            (1329, 0x3f8f_457c_a67f_88a9),
            (366, 0x3fee_98f1_99e0_a20d),
            (912, 0x3fe1_4b57_3db1_ff33),
            (653, 0x3fe3_3036_7a64_cdfb),
            (855, 0x3fec_957d_c0dd_575c),
            (1281, 0x3fe5_fd71_ed2f_7792),
            (156, 0x3fee_7116_fc57_0d99),
            (1207, 0x3fdd_b736_43df_194a),
            (917, 0x3fbd_ba8a_48dd_995c),
            (632, 0x3fc5_5c30_2268_0707),
            (802, 0x3fea_b4ef_1beb_2f55),
            (662, 0x3fe3_fbea_82f6_b984),
            (378, 0x3fe3_dff1_db85_3a9a),
            (1112, 0x3fd7_631a_a06c_3f0b),
            (728, 0x3fc0_28f5_2ae4_1394),
        ],
    ),
    (
        "55f02fec320c90030783c20f655509ab61183a5c9a437c99",
        100,
        &[
            (35, 0x3fe7_f98a_a1f4_dfc3),
            (43, 0x3f63_8d6a_7067_4d46),
            (3, 0x3fee_cee7_1147_d2da),
            (25, 0x3fce_f533_3f65_d0e2),
            (17, 0x3f99_0324_72dd_812b),
        ],
    ),
    (
        "38d5edfc31f2deb6c3ba6933e72e295849425aa267dea480",
        1448,
        &[
            (1162, 0x3fe3_2689_6aa5_78c4),
            (50, 0x3fca_d025_3b8f_7302),
            (1174, 0x3fe6_6e01_7faf_ac6c),
            (93, 0x3fba_0b64_049b_00b7),
            (535, 0x3fdf_3891_3b42_7ef0),
            (1159, 0x3fe3_5fff_7045_e905),
            (958, 0x3fdc_e73f_4de3_5fd8),
            (812, 0x3fbe_cf3d_8d4e_af4d),
            (421, 0x3feb_dfca_ee32_6482),
            (935, 0x3fd5_d747_bd05_66bb),
            (711, 0x3fd1_a6e5_4d50_64f2),
            (234, 0x3fd7_e8ab_2d57_2dbf),
            (893, 0x3fe3_44d8_40a6_d08e),
            (366, 0x3fed_ae8c_c248_b64b),
            (835, 0x3fcf_932c_57ea_cf15),
            (1437, 0x3fe2_cd44_dfb6_c58f),
            (1363, 0x3fc0_9ef6_710c_9801),
            (925, 0x3fd6_31e6_4a85_8b5d),
            (971, 0x3fe5_68c3_46ed_73ff),
        ],
    ),
    (
        "38d5edfc31f2deb6c3ba6933e72e295849425aa267dea480",
        100,
        &[
            (20, 0x3fdd_28f9_07e3_92a2),
            (50, 0x3feb_3273_9856_96ac),
            (27, 0x3fb4_4914_eb43_f52e),
            (93, 0x3fb2_6c2a_9d9c_fb2b),
            (31, 0x3fe3_5995_31c6_86ce),
            (61, 0x3fc5_2ca9_4903_9148),
            (8, 0x3fae_a7f7_64a3_75c1),
            (97, 0x3fef_c9ad_f02f_0b3c),
            (30, 0x3fdc_d050_41cf_2eba),
            (89, 0x3fe0_e666_0be0_a400),
            (58, 0x3fe9_e7f2_3fc4_1f37),
            (75, 0x3fe9_e0b1_b626_b5f8),
            (36, 0x3fb6_ca9f_1f5f_d59e),
            (41, 0x3fe9_8374_102e_f698),
            (43, 0x3fc9_2a79_619e_3861),
            (9, 0x3fb0_ff47_7e97_9179),
            (69, 0x3fe1_e9e5_317a_8231),
            (85, 0x3fd1_8535_96fa_adcd),
            (76, 0x3fcb_e9ff_6dc8_d723),
            (3, 0x3fbc_6fd7_2034_8207),
            (54, 0x3fa5_5559_a17b_8f4e),
            (62, 0x3fdd_bbf8_cd9f_8b38),
            (88, 0x3f87_9c16_d795_7aa7),
            (49, 0x3fe7_2e67_7134_181b),
            (92, 0x3fd2_df86_c61a_e98d),
            (59, 0x3fc5_f638_af9f_713b),
            (73, 0x3fe7_af27_0759_01b1),
            (45, 0x3fb7_c85e_d150_b5bc),
            (40, 0x3fe6_177e_ca8d_47fd),
            (48, 0x3f9b_64c2_25af_4166),
            (91, 0x3fea_c073_1f4f_3553),
            (26, 0x3fe3_8db9_8673_c5bb),
            (6, 0x3fd1_b5fd_cae5_33d1),
            (55, 0x3fe5_67f2_5eb5_bf58),
            (71, 0x3fdb_48be_e6d1_a867),
            (87, 0x3fb6_f26d_adb2_64cb),
            (0, 0x3fe6_3124_bce6_5c91),
            (63, 0x3fe5_8d42_eaf1_b17d),
            (66, 0x3fd0_4e32_aeb1_7f7e),
            (53, 0x3fbc_6448_ce91_e49e),
            (35, 0x3fe3_eae6_deaf_d427),
            (12, 0x3fd5_ba05_3c0c_ebd7),
            (33, 0x3fdd_9f0d_0e93_fdff),
            (25, 0x3feb_14e1_c17f_e7e6),
            (86, 0x3fcc_6a90_e261_fb22),
            (17, 0x3fe1_e082_73d3_223d),
            (64, 0x3fcf_cf6c_1c9d_3afe),
            (15, 0x3fb0_a5bd_953a_24e5),
            (28, 0x3f94_4e59_61e6_2e8b),
        ],
    ),
];

/// Reads bytes in hexadecimal.
pub(super) fn bytes(hexadecimal: &str) -> Vec<u8> {
    hexadecimal
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// Reads an array of bytes in hexadecimal.
pub(super) fn array<const N: usize>(hexadecimal: &str) -> [u8; N] {
    bytes(hexadecimal).try_into().unwrap()
}
