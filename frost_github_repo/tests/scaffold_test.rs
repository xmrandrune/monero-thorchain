use frost_monero_threshold::frost_ed25519_suite as frost;
use frost_monero_threshold::dalek::scalar::Scalar;
use frost_monero_threshold::dalek::constants::ED25519_BASEPOINT_POINT;
use frost_monero_threshold::dalek::traits::IsIdentity;
use rand::rngs::OsRng;

#[test]
fn frost_library_loads() {
    // Verify FROST types are accessible
    let _identifier = frost::Identifier::try_from(1u16).expect("valid identifier");
    // If this compiles and runs, FROST is linked correctly
}

#[test]
fn dalek_scalar_multiplication_works() {
    // Generate a random scalar (simulating a private key)
    let mut rng = OsRng;
    let scalar = Scalar::random(&mut rng);

    // Compute public key: P = scalar * G
    let public_point = ED25519_BASEPOINT_POINT * scalar;

    // Verify it's a valid point (not identity)
    assert!(!public_point.is_identity());
}

#[test]
fn scalar_from_bytes_round_trip() {
    let mut rng = OsRng;
    let original = Scalar::random(&mut rng);
    let bytes = original.to_bytes();
    let recovered = Scalar::from_bytes_mod_order(bytes);
    assert_eq!(original, recovered);
}
