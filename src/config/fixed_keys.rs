//! 闂佹悶鍎遍幖顐︽偩妤ｅ啫瀚夌€广儱鎳庨～銈夋煕閿濆啫濡奸柣锔藉灴閺岋箓濡烽婊咁槱TEST-ONLY闂佹寧绋愰懗鍫曘€呴敃鈧～銏ゅ閵忊剝娈㈡繛瀛樼矊缁ㄥジ骞戦姀鈩冨闁哄洨濮甸弲绋棵瑰┃鐘叉噹缁犳艾顭胯閸犳稓妲愬璺何?
//!
//! 婵炴垶鎸诲鑺ュ閳哄懎绀傜€广儱妫涘Σ銊︾箾閸″繆鍋撻搹顐㈠壔闂?闂備焦褰冪粔鍫曟偪閸℃稑绫嶉柤鎼佹涧閳锋棃鎮跺☉妯绘拱婵℃祴鍋撻柣鐘冲姉閺佺鈻撻幋锔解挄闊洦姊圭花姘舵倵闂堟稒顥㈤柟鍛婄矒閹粙鎮㈢粙璺ㄤ海闂佹寧绋戦懟顖毭洪幘瀵搁檮婵°倐鍋撻柣锔藉灴閺岋箓濡烽妶鍕瀺闁瑰吋娼欑换鎰板垂椤忓牆绀岄柡宓懎鐓戦梻浣瑰絻缁绘劙宕€靛摜纾炬い鏇炴缁?
//! 缂備礁鍊藉畷鐢稿吹鎼淬劍鍋ㄩ柣鏃傤焾閻忓洤鈽夐幘顖氫壕濠电偛妫岄埀顒冩珪閸婄敻鏌涢幇顓犳噧闁告瑥妫欑粙澶屸偓锝庡亝閻撴瑩鎮介娑欏€愰柛锝嗘そ閺佸秴鈻旀穱顧竩er.rs 闂佸憡鍑归崹鐗堟叏閳哄懎绫嶉柛鎾茬劍缁绢垶鏌熼幁鎺戝姤鐞氭瑩鏌＄€ｎ偄濮х紒杈ㄧ箖缁嬪顓奸崨顓熸珒闂?server.json闂?
use crate::credentials::bbs::{BBSPublicKey, BBSSecretKey};
use crate::credentials::cl::{CLPublicKey, CLSecretKey};
use crate::credentials::rsa::{RSAPublicKey, RSASecretKey};
use crate::credentials::schnorr::{SchnorrPublicKey, SchnorrSecretKey};

const BBS_PK: &str = r###"{"issuer_pk":"on6eKZ69OB+n7spocH+KnY7VKIHKIL3ldSQ33fNFUIf36IdK9baOLIPlPtWOp2cyFDq5M7XfsGw93LlMVuzQdxb3WjKtn+TCH+bDhpHjkXhmI5UPWAjtA0lJBB2RHy64","w":"k+ArYFJxn2B9rNOgiCdPZVlr0NCZILYatdphu9x/UEkzTPESE5RdV+WsfQVdBCt+AkqisvCPCpEmCAUnLcUQUcbketT6QDsCtFELZHrj0XcLrAMmqAW779SAVsjBIb24","g":"ixTYRte0XXmHU3EM1SvvtyYf47SICnfsO+Tb89dfH+XxZKq2yJsyR36rIaWzxpww","g0":"o/vMJau8cqGa8Pepdib2jvLhL8yShASei6PK56og+pBz2hn8JDgsRyDS2XugQ0B5","g1":"pMyYseWBsvCRajI76B89Q1aKylc/iT7Og69aqLHdQ3zFADBrA1VnApb7L69/TkJK","h":"rBS296aCSJSKfQ135YdK8xHM9nR5RwSbm0+O2PtIdonkuCbqhPta8J9A1Bl+AHoX","h0":"kw1SYWOKc51e/IsupaQ7xAjeNy399Mf8dJeDpedGg9G1LESrEJ47HqX2O+oiNZ1J","g_commit":"pxPW27fVqWsm95ExRO7+mdwD6gsym2yPdwfRYNMgz95bsmaAfmB+HK9qjZ/Yfwgu","h_commit":"oh8iXMARmMg29yzFQUfrY67wIiR6Sr/ICPmXk+C1MmiOZ8FfRgP9oBVD9OqvaOaC"}"###;
const BBS_SK: &str = r###""Q08JE3eDdhwyo+ZRb1njtGTgLCB//oOBpkUXsTCMtlA=""###;
const CL_PK: &str = r###"{"n":"mlfQLE04GqjSz/rWrfGsYFnJVVbNsTWWFpup/JRwwlsqYphWQfOgYLpDmMqBRu+UB9ShFKfmuyjB1pr4SBzs2vf3eDRWT2BI79u+ysvjmY2RfP2DpzAbMlqej3H2b38ZNlSGyLsPNU8tXJ1tZx0UhSv0xWP6I45zNtqIpXSs1Yt4BrRx1KMMmE4Pyj93g4OkYA26mVZuXMBa8GL654oyPLCqO95+CTlddowzVg4i8yWDhY5yla+a5/X1spPf+R6h4YFcKvEAHwrdSMs7XlUhxBtk7aHhII6GUm3s73Dn74GOEs81kkJdt+nj6bv5TWY85lr29/cSqisNu2yDuNBwtw==","a":"mFBCT7Sl9xSPmAQXEkYD0Za/d36Z7BlOn34sZnE8omV4A8eWBUih0JWpLfzcWMH9kA4ZjNWmnGLuwfr1XxwN4Kmd2h9UvQmDVqyAcTaXvhq7rgGOxTstwX55sBy/wMSnrdnwpYvJqrDs8dnADZUm5b11MBDoEscAc7i4MTKEaejrcwRFFd8hixTWGzJoWgMlnEBS61nKolZuJuqqKMy7OuVPGvn7jpywtnM/DGLSJqVyaHxOqg8NE0yLf3Wyqfql2X/nIPGd9QDgR44peI/b8SDdsu2peGEogywsNY0MncFhgs+Yxnc4HsKqFyj4mBHFhto541U9TA1fH5R8i9xXRw==","b":"jkWRurnao0ekksEPd9iKMlgNVaWgd2DyW/JZn/ZYCVBzY/HJUkyXpwhBwpSFc2hktGvA5X8EsNmqbHWhl4N9m5Es9prlMTQSzGmYeFQqg18b+N7ABN8q5dsa1ZCP12gz4BtwZbmyPiJaYj510mZYSt0ZOrkg+/UoV6xRDt9sWyuqRLckWvoXOPTKczdBc2O4bVaeh2buKETfUYnXSyw6+TPF23zHX6YhoMuoluCIycJ5M6UymJ1UFqpJ+GcLscx+0tqRk5ecYlu7E8wTeh0uRN2i1mNkDddPD3H8GFlSI/ceEdUdm1p3HE6SU/RKxXbc6DAeKvLVYlvtgJVizuGT7w==","c":"SnlxSw0g00rM3BnzTdt8p/CU1HGyL9VJc42HkDvrgsdwMzNfKhVAxYyNxnAWdrxX28fW3BGimfEsVivdt3nrWSDtKSAwlVA/eJVI9wzBP1OtLSvk8jkppeXUuRRkEquDcE8qQ3GsERCLduslTEL1arPYs7T8jP4H/j3fd0jEMktHvUOxWFXq3mc+89lSnAGH8dr67T0MyjnRqHLSPcP8b7IrFK1BV6kMQ62YWyYJamFp1GwZNXHgUHV2cW4YGzRDRW278jgcT4GcEm/bPSVQNE+EYrbWKtjjQdEkZiYYmIxr+eT26AErZDjrRlmLVSk13Za3Co43oq4V7BTwOaVIzg==","g":"YJJvY7C2JRSWUF964+KiaZHzwH5oreyNk3js0NyWlN+B0dax7BYyVkUNfipVwYEWZIn5/1Pr1WGRQU8viuGBSEyRv03Qg74Z6FmWpE1KCKqNRyS7wa77kSri6swh1FFAV/QB+OegB+RVzvs7O3xDhhidp4otWAYFiC6O2eb9YpdYzyDUab5wLz1TtjFKK+8+Ap4XT097RrQw6KKG96urAAl97PaLDYBih3vjQCwSllwStOsJALHdpIute8g2ZR5SW2+d/oEnz8DvgOaN2Y5GBchW1/UcHp8HHWnVTHxSB9iPdPQ9hqi5Q4Wl1Szfn6StMGjm1trpka/lK4zDxl3PpQ=="}"###;
const CL_SK: &str = r###"{"p":"1uTfjUKehrwEx5vLwZJLk6yi+ncwCV9ih9QJR9kKkfjCoI0cj2ekXYUrFnerxC49BeHNoLCwVgtVUGGOw1EEcWk9nHWC7EitjHJjQT5JEm1m1c/7LXaPbz774DG466iInGBaewQ3QaIAMaUWC7vMO1WYZLiXydE0rO7dW8MmXvs=","q":"t93SmmAAGkAOpARfd0XLdfMLi5pPj8aZPdMgb/ZeEiLO7fjJEkeaZNlG6dj7/3KLNTBZ/RIViVSUjEbrrb8DiiYOTdv5ciCwL+/TTLpgITkj4ftC3H7C48QUFv1K0mHHKgvUUzoC0EQgH7OPGAfUxbiaqpzBqWI03NljDLIGmHU="}"###;
const RSA_PK: &str = r###""MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAsCs4iAduyn4i0rxgiHl7hpFRJylNNMG9tqAioadWGlwzjyabkZsSIUZD4AqWEJq3Pj+DAZnPOEO5USU0CLEEBfCcVonJQ7dwARAUUXXCwFUHNMhCF2x5gQGfoXW6SLZHxhrcHsEgswF9dikxb2s9h/kBQE3J+QcXyJnXZKOsiOMvVTBg4SNIvxuZ3YJYnTwPmS+eAUBdj2v9fChGQBD2xhGyJNW+wHsG9qlKmLQF7IOnXHcGnI8WgCOzddXANaOpYxQuoTmWrNThqCD3or6rZgteLA/m2ithk1lYkb0iGr2Ogy9h6hgjoDSItsYtQZVYlqnXwkryYPQHOWWivuwsZ4sT0zqXVR4qOAWdb++HkLHm0Qs9RKMWLjakKdK+liWUzJwi6ii/iSOUXpklvdi/kDi1IQOJVvCoyq/76ehAh5YkG2zOjkahT7Iq53D7zej5zN1TGFtlTeaLX+1CA2KRKWKtrgbLxAM8ho8lm1X4FFjjuLXoKwBbxjqWFNqNbPqRAgMBAAE=""###;
const RSA_SK: &str = r###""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""###;
const SCH_PK: &str = r###""A9OnIC2goR8H4T97R60viZoNUt7IQ/H3ACK7qmrhLKpt""###;
const SCH_SK: &str = r###""HO7g/meTRYmLycPZtnAhDXhh2Ob55NZ4ROxc/6MJj+g=""###;

pub(crate) fn fixed_server_keys() -> anyhow::Result<crate::api::server::ServerKeys> {
    let parse = |name: &str, s: &str| -> anyhow::Result<serde_json::Value> {
        serde_json::from_str(s).map_err(|e| anyhow::anyhow!("{name}: {e}"))
    };
    let bbs_pk: BBSPublicKey = serde_json::from_value(parse("bbs_pk", BBS_PK)?)
        .map_err(|e| anyhow::anyhow!("bbs_pk: {e}"))?;
    let bbs_sk: BBSSecretKey = serde_json::from_value(parse("bbs_sk", BBS_SK)?)
        .map_err(|e| anyhow::anyhow!("bbs_sk: {e}"))?;
    let cl_pk: CLPublicKey =
        serde_json::from_value(parse("cl_pk", CL_PK)?).map_err(|e| anyhow::anyhow!("cl_pk: {e}"))?;
    let cl_sk: CLSecretKey =
        serde_json::from_value(parse("cl_sk", CL_SK)?).map_err(|e| anyhow::anyhow!("cl_sk: {e}"))?;
    let rsa_pk: RSAPublicKey = serde_json::from_value(parse("rsa_pk", RSA_PK)?)
        .map_err(|e| anyhow::anyhow!("rsa_pk: {e}"))?;
    let rsa_sk: RSASecretKey = serde_json::from_value(parse("rsa_sk", RSA_SK)?)
        .map_err(|e| anyhow::anyhow!("rsa_sk: {e}"))?;
    let schnorr_pk: SchnorrPublicKey = serde_json::from_value(parse("sch_pk", SCH_PK)?)
        .map_err(|e| anyhow::anyhow!("sch_pk: {e}"))?;
    let schnorr_sk: SchnorrSecretKey = serde_json::from_value(parse("sch_sk", SCH_SK)?)
        .map_err(|e| anyhow::anyhow!("sch_sk: {e}"))?;
    Ok(crate::api::server::ServerKeys {
        bbs_pk,
        bbs_sk,
        cl_pk,
        cl_sk,
        rsa_pk,
        rsa_sk,
        schnorr_pk,
        schnorr_sk,
    })
}
