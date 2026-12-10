import { Module } from '@nestjs/common';
import { InternalUsersController } from './internal-users.controller.js';
import { ServiceCredentialGuard } from './service-credential.guard.js';

@Module({
  controllers: [InternalUsersController],
  providers: [ServiceCredentialGuard],
})
export class InternalModule {}
