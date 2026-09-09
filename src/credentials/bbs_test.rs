
#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::bbs::BBSScheme;
    use crate::credentials::traits::AnonymousCredentialScheme;
    use crate::app::error::ApiResult;

    #[test]
    fn test_bbs_multiple_spends() {
        // 1. Setup
        let (pk, sk) = BBSScheme::keygen().unwrap();
        let user_sk = BBSScheme::generate_user_sk();
        let usage_limit = 5;

        // 2. Issue
        let issue_req = BBSScheme::issue_request(&pk, &user_sk, usage_limit).unwrap();
        let issue_resp = BBSScheme::issue_response(&pk, &sk, &issue_req).unwrap();
        let credential = BBSScheme::issue_update(&pk, &issue_req, &issue_resp, &user_sk).unwrap();

        // 3. Spend 1 (Index 1)
        let index1 = 1;
        let show1 = BBSScheme::show_credential(&pk, &user_sk, &credential, index1).unwrap();
        let verify1 = BBSScheme::verify_credential(&pk, &show1);
        assert!(verify1.is_ok(), "First spend should succeed");

        // 4. Spend 2 (Index 2)
        let index2 = 2;
        let show2 = BBSScheme::show_credential(&pk, &user_sk, &credential, index2).unwrap();
        let verify2 = BBSScheme::verify_credential(&pk, &show2);
        
        match verify2 {
            Ok(valid) => assert!(valid, "Second spend should be valid"),
            Err(e) => panic!("Second spend failed: {:?}", e),
        }
        
        // 5. Spend 1 again (Replay Attack)
        let verify1_replay = BBSScheme::verify_credential(&pk, &show1);
        assert!(verify1_replay.is_err(), "Replay of index 1 should fail");
    }
}
