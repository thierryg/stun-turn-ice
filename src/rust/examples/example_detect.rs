// Example: use the fwkit crate's detection primitives.
// Run: cargo run --example example_detect
use fwkit::detect;

fn main() {
    let beacon = [0.0, 60.0, 120.0, 180.0, 240.0, 300.0];
    let human = [0.0, 3.0, 120.0, 121.0, 400.0];
    for (name, ts) in [("beacon", &beacon[..]), ("human", &human[..])] {
        let (is_b, mean, cv) = detect::beaconing(ts, 0.25);
        println!("{name:7} is_beacon={is_b} mean={mean:.1}s cv={cv:.2}");
    }
    println!("entropy(random hex label) = {:.2}", detect::shannon_entropy(b"a1b2c3d4e5f6a7b8"));
    println!("verdict = {}", detect::firewall_verdict(2, 0, 7));
}
