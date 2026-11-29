mod demo_ecdh;
mod demo_pq;

fn main() {
    println!("=== Running Demo 1: Classical ECDH + Viewing Key + zkVM Claim ===");
    demo_ecdh::run();

    println!("\n=== Running Demo 2: Post-Quantum ML-KEM-512 + Hash Address + zkVM Claim ===");
    demo_pq::run();
}
