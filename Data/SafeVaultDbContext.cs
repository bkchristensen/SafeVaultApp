using Microsoft.EntityFrameworkCore;
using SafeVaultApp.Data.Models;

namespace SafeVaultApp.Data;

public class SafeVaultDbContext : DbContext
{
    public SafeVaultDbContext(DbContextOptions<SafeVaultDbContext> options) : base(options) { }

    // DbSets for your tables
    public DbSet<User> Users { get; set; }
    public DbSet<VaultItem> VaultItems { get; set; }
    public DbSet<AuditLog> AuditLogs { get; set; }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        // Configure relationships
        modelBuilder.Entity<VaultItem>()
            .HasOne(v => v.User)
            .WithMany(u => u.VaultItems)
            .HasForeignKey(v => v.UserId)
            .OnDelete(DeleteBehavior.Cascade);

        modelBuilder.Entity<AuditLog>()
            .HasOne(a => a.User)
            .WithMany()
            .HasForeignKey(a => a.UserId)
            .OnDelete(DeleteBehavior.SetNull);

        // Configure indexes for performance
        modelBuilder.Entity<User>()
            .HasIndex(u => u.Username)
            .IsUnique();

        modelBuilder.Entity<User>()
            .HasIndex(u => u.Email)
            .IsUnique();

        modelBuilder.Entity<VaultItem>()
            .HasIndex(v => new { v.UserId, v.Category });

        modelBuilder.Entity<AuditLog>()
            .HasIndex(a => a.Timestamp);
    }
}